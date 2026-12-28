#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use alembic_vmm::vsock::vsock_connect;
use serde::{Deserialize, Serialize};

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_REQ_BODY_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_RESP_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_CONCURRENT: usize = 64;
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);

const ALLOWED_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "DELETE"];
const HOP_HEADERS: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
];

// --- 1. Declarative Strict Routing Config & Default-Deny Matcher ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressRoute {
    pub host: String,
    pub path_prefix: String,
    pub vsock_socket: PathBuf,
    pub guest_port: u32,
    #[serde(default)]
    pub strip_prefix: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressConfig {
    pub routes: Vec<IngressRoute>,
}

#[derive(Debug, Clone)]
pub struct IngressServerConfig {
    pub config: IngressConfig,
    pub io_timeout: Duration,
    pub max_concurrent: usize,
}

impl IngressServerConfig {
    pub fn new(config: IngressConfig) -> Self {
        Self {
            config,
            io_timeout: DEFAULT_IO_TIMEOUT,
            max_concurrent: DEFAULT_MAX_CONCURRENT,
        }
    }
}

impl IngressConfig {
    /// Default-deny longest-prefix route lookup respecting segment boundaries.
    /// Returns `None` on invalid host/path or when no route matches.
    pub fn match_route(&self, host: &str, path: &str) -> Option<&IngressRoute> {
        let norm_host = normalize_host(host)?;
        let (clean_path, _) = parse_and_validate_target(path)?;
        self.routes
            .iter()
            .filter_map(|route| {
                if route.guest_port == 0 {
                    return None;
                }
                if normalize_host(&route.host).as_deref() != Some(norm_host.as_str()) {
                    return None;
                }
                let prefix = normalize_prefix(&route.path_prefix)?;
                prefix_matches(clean_path, prefix).then_some((route, prefix.len()))
            })
            .max_by_key(|(_, len)| *len)
            .map(|(route, _)| route)
    }
}

/// Normalize an HTTP `Host` header: strip optional `:port`, strip optional single trailing `.`,
/// and convert ASCII to lowercase. Rejects invalid syntax, ports, or control/authority chars.
pub fn normalize_host(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#' | b'%')
        })
    {
        return None;
    }
    let parse_port = |s: &str| {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u16>().ok().filter(|&p| p != 0))
            .flatten()
    };
    if raw.starts_with('[') {
        let close = raw.find(']')?;
        let (host, rest) = (&raw[..=close], &raw[close + 1..]);
        if host.len() <= 2 || host[1..close].contains(['[', ']']) {
            return None;
        }
        if !rest.is_empty() {
            let port_str = rest.strip_prefix(':')?;
            parse_port(port_str)?;
        }
        return Some(host.to_ascii_lowercase());
    }
    let host = match raw.bytes().filter(|&b| b == b':').count() {
        0 => raw,
        1 => {
            let (h, p) = raw.split_once(':')?;
            parse_port(p)?;
            h
        }
        _ => return None,
    };
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strictly validate an origin-form request target before route matching.
/// Splits `#fragment` and `?query` from the path, and rejects missing leading `/`, `//`, `\`,
/// NUL/control chars, `.` / `..` traversal, and percent-encoded `.`, `/`, `\`, or control bytes.
pub fn parse_and_validate_target(target: &str) -> Option<(&str, Option<&str>)> {
    if target.is_empty()
        || !target.starts_with('/')
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return None;
    }
    let before_frag = target.split_once('#').map_or(target, |(p, _)| p);
    let (path, query) = match before_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (before_frag, None),
    };
    if !path.starts_with('/')
        || path.contains("//")
        || path.contains("..")
        || path.split('/').any(|seg| seg == ".")
    {
        return None;
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let decoded = (hex_val(bytes[i + 1])? << 4) | hex_val(bytes[i + 2])?;
            if decoded == b'.'
                || decoded == b'/'
                || decoded == b'\\'
                || decoded < 0x20
                || decoded == 0x7f
            {
                return None;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Some((path, query))
}

fn normalize_prefix(prefix: &str) -> Option<&str> {
    if prefix.contains(['?', '#']) {
        return None;
    }
    let (valid, None) = parse_and_validate_target(prefix)? else {
        return None;
    };
    if valid == "/" {
        Some("/")
    } else {
        let trimmed = valid.trim_end_matches('/');
        trimmed.starts_with('/').then_some(trimmed)
    }
}

fn prefix_matches(path: &str, norm_prefix: &str) -> bool {
    if norm_prefix == "/" {
        true
    } else {
        path == norm_prefix
            || path
                .strip_prefix(norm_prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Rewrite validated `(path, query)` according to `route.strip_prefix`.
pub fn rewrite_path(path: &str, query: Option<&str>, route: &IngressRoute) -> String {
    let rewritten = if route.strip_prefix {
        match normalize_prefix(&route.path_prefix) {
            Some("/") | None => path,
            Some(prefix) => match path.strip_prefix(prefix) {
                Some("") => "/",
                Some(rest) => rest,
                None => path,
            },
        }
    } else {
        path
    };
    match query {
        Some(q) => format!("{rewritten}?{q}"),
        None => rewritten.to_string(),
    }
}

// --- 2. Hardened HTTP/1.1 Parser ---

type HttpErr = (u16, &'static str);
type HeadBuf = (Vec<u8>, Vec<u8>);
type Headers<'a> = Vec<(&'a str, &'a str)>;

struct Request<'a> {
    method: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    norm_host: String,
    headers: Headers<'a>,
    content_length: u64,
}

fn read_head<R: Read>(r: &mut R) -> Result<Option<HeadBuf>, HttpErr> {
    let (mut buf, mut chunk) = (Vec::with_capacity(1024), [0u8; 1024]);
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let leftover = buf.split_off(pos + 4);
            buf.truncate(pos);
            return Ok(Some((buf, leftover)));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err((431, "headers exceed 16 KiB limit"));
        }
        let cap = (MAX_HEADER_BYTES - buf.len()).min(chunk.len());
        match r.read(&mut chunk[..cap]) {
            Ok(0) if buf.is_empty() => return Ok(None),
            Ok(0) => return Err((400, "unexpected EOF in headers")),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err((400, "failed reading headers")),
        }
    }
}

fn parse_lines(raw: &[u8]) -> Result<(&str, Headers<'_>), HttpErr> {
    let text = (!raw.contains(&0))
        .then(|| std::str::from_utf8(raw).ok())
        .flatten()
        .ok_or((400, "invalid header bytes"))?;
    let mut lines = text.split("\r\n");
    let start = lines.next().ok_or((400, "empty request"))?;
    let bad_ctl = |s: &str, tab: bool| {
        s.bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0x7f || (b < 0x20 && !(tab && b == b'\t')))
    };
    if bad_ctl(start, false) {
        return Err((400, "illegal control character"));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() || line.starts_with([' ', '\t']) || bad_ctl(line, true) {
            return Err((400, "obs-fold or control character in header"));
        }
        let (name, val) = line.split_once(':').ok_or((400, "malformed header"))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err((400, "invalid header name"));
        }
        headers.push((name, val.trim_matches([' ', '\t'])));
    }
    Ok((start, headers))
}

fn parse_content_length(
    headers: &[(&str, &str)],
    max_bytes: u64,
    bad_code: u16,
    too_large_code: u16,
) -> Result<(Option<u64>, bool), HttpErr> {
    let (mut cl, mut has_te) = (None, false);
    for &(name, val) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            if cl.is_some() || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err((bad_code, "invalid or duplicate Content-Length"));
            }
            let parsed = val
                .parse::<u64>()
                .map_err(|_| (bad_code, "bad Content-Length"))?;
            if parsed > max_bytes {
                return Err((too_large_code, "body exceeds 16 MiB limit"));
            }
            cl = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
        }
    }
    Ok((cl, has_te))
}

fn parse_request(raw: &[u8]) -> Result<Request<'_>, HttpErr> {
    let (start, headers) = parse_lines(raw)?;
    let parts: Vec<&str> = start.split(' ').collect();
    let [method, target, "HTTP/1.1"] = parts.as_slice() else {
        return Err((400, "invalid request line or HTTP version"));
    };
    if !ALLOWED_METHODS.contains(method) {
        return Err((405, "unsupported HTTP method"));
    }
    let (path, query) =
        parse_and_validate_target(target).ok_or((400, "invalid or unsafe request path"))?;
    let (cl, has_te) = parse_content_length(&headers, MAX_REQ_BODY_BYTES, 400, 413)?;
    if has_te {
        return Err((400, "Transfer-Encoding forbidden"));
    }
    let mut host_hdr = None;
    for &(name, val) in &headers {
        if name.eq_ignore_ascii_case("host") && host_hdr.replace(val).is_some() {
            return Err((400, "multiple Host headers"));
        }
    }
    let norm_host = normalize_host(host_hdr.ok_or((400, "missing Host header"))?)
        .ok_or((400, "invalid Host header"))?;
    Ok(Request {
        method,
        path,
        query,
        norm_host,
        headers,
        content_length: cl.unwrap_or(0),
    })
}

fn write_error<W: Write>(w: &mut W, (code, msg): HttpErr) -> io::Result<()> {
    let reason = match code {
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Bad Gateway",
    };
    write!(
        w,
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{msg}\n",
        msg.len() + 1
    )?;
    w.flush()
}

fn collect_connection_tokens<'a>(headers: &[(&'a str, &'a str)]) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, v)| v.split(',').map(str::trim).filter(|t| !t.is_empty()))
        .collect()
}

fn is_hop_by_hop(name: &str, dynamic: &[&str]) -> bool {
    if HOP_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h)) {
        return true;
    }
    // Never allow client/backend Connection tokens to strip framing or Host headers (CL.0 smuggling).
    if name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("host")
    {
        return false;
    }
    dynamic.iter().any(|h| name.eq_ignore_ascii_case(h))
}

fn relay_request_body<R: Read, W: Write>(
    leftover: &[u8],
    client: &mut R,
    upstream: &mut W,
    content_length: u64,
) -> Result<(), HttpErr> {
    let mut chain = io::Cursor::new(leftover).chain(client).take(content_length);
    let mut buf = [0u8; 8192];
    let mut total = 0u64;
    loop {
        match chain.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                upstream
                    .write_all(&buf[..n])
                    .map_err(|_| (502, "vsock backend write failed"))?;
                total += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err((400, "request body read error")),
        }
    }
    if total != content_length {
        return Err((400, "truncated request body"));
    }
    Ok(())
}

// --- 3. Layer 2 Ingress Reverse Proxy Server (TCP -> AF_VSOCK) ---

pub struct IngressServer {
    config: IngressServerConfig,
}

impl IngressServer {
    pub fn new(config: IngressServerConfig) -> Self {
        Self { config }
    }

    pub fn handle_client(&self, mut client: TcpStream) {
        let _ = client.set_read_timeout(Some(self.config.io_timeout));
        let _ = client.set_write_timeout(Some(self.config.io_timeout));
        if let Err(err) = self.serve_one(&mut client) {
            let _ = write_error(&mut client, err);
        }
    }

    fn serve_one(&self, client: &mut TcpStream) -> Result<(), HttpErr> {
        let Some((head_bytes, leftover)) = read_head(client)? else {
            return Ok(());
        };
        let req = parse_request(&head_bytes)?;

        // Default-deny route lookup strictly BEFORE touching any vsock socket.
        let route = self
            .config
            .config
            .match_route(&req.norm_host, req.path)
            .ok_or((404, "no matching ingress route"))?;

        let mut upstream = vsock_connect(&route.vsock_socket, route.guest_port)
            .map_err(|_| (502, "failed to connect to vsock backend"))?;
        let _ = upstream.set_read_timeout(Some(self.config.io_timeout));
        let _ = upstream.set_write_timeout(Some(self.config.io_timeout));

        let target = rewrite_path(req.path, req.query, route);
        let mut out = format!(
            "{} {target} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            req.method, req.norm_host
        );
        let dyn_req_hop = collect_connection_tokens(&req.headers);
        for &(k, v) in &req.headers {
            if !is_hop_by_hop(k, &dyn_req_hop) && !k.eq_ignore_ascii_case("host") {
                out.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        out.push_str("\r\n");

        upstream
            .write_all(out.as_bytes())
            .map_err(|_| (502, "vsock backend write failed"))?;
        if req.content_length > 0 {
            relay_request_body(&leftover, client, &mut upstream, req.content_length)?;
        }
        let _ = upstream.flush();

        let (resp_head, resp_leftover) = read_head(&mut upstream)
            .map_err(|_| (502, "malformed backend response"))?
            .ok_or((502, "empty backend response"))?;
        let (status_line, resp_headers) =
            parse_lines(&resp_head).map_err(|_| (502, "invalid backend headers"))?;
        let code = status_line
            .split(' ')
            .nth(1)
            .filter(|c| {
                c.len() == 3
                    && c.bytes().all(|b| b.is_ascii_digit())
                    && status_line.starts_with("HTTP/1.")
            })
            .and_then(|c| c.parse::<u16>().ok())
            .filter(|&c| c >= 200)
            .ok_or((502, "invalid backend status line"))?;

        let (resp_cl, resp_te) = parse_content_length(&resp_headers, MAX_RESP_BYTES, 502, 502)?;
        if resp_te || resp_leftover.len() as u64 > MAX_RESP_BYTES {
            return Err((502, "invalid or oversized backend response"));
        }

        let dyn_resp_hop = collect_connection_tokens(&resp_headers);
        let mut resp_out = format!("{status_line}\r\n");
        for (k, v) in resp_headers {
            if !is_hop_by_hop(k, &dyn_resp_hop) {
                resp_out.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        resp_out.push_str("Connection: close\r\n\r\n");

        if client.write_all(resp_out.as_bytes()).is_ok()
            && req.method != "HEAD"
            && code != 204
            && code != 304
        {
            let max_body = resp_cl.map_or(MAX_RESP_BYTES, |cl| cl.min(MAX_RESP_BYTES));
            let first = resp_leftover.len().min(max_body as usize);
            if (first == 0 || client.write_all(&resp_leftover[..first]).is_ok())
                && max_body > first as u64
            {
                let remaining = max_body - first as u64;
                match io::copy(&mut (&mut upstream).take(remaining), client) {
                    Ok(copied) => {
                        if let Some(cl) = resp_cl {
                            let relayed = first as u64 + copied;
                            if relayed < cl {
                                eprintln!(
                                    "ingress-proxy: backend response body truncated ({relayed} of {cl} bytes)"
                                );
                            }
                        } else if copied == remaining {
                            let mut probe = [0u8; 1];
                            if matches!(upstream.read(&mut probe), Ok(1..)) {
                                eprintln!(
                                    "ingress-proxy: backend close-delimited response exceeded {MAX_RESP_BYTES} byte cap"
                                );
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("ingress-proxy: backend body relay error: {e}");
                    }
                }
            }
        }
        let _ = client.flush();
        Ok(())
    }
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn(active: &Arc<AtomicUsize>, max_concurrent: usize) -> Option<ConnGuard> {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= max_concurrent {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ConnGuard(Arc::clone(active))),
            Err(actual) => cur = actual,
        }
    }
}

pub fn serve_tcp(listener: TcpListener, server: Arc<IngressServer>) -> io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    let limit = server.config.max_concurrent;
    for conn in listener.incoming() {
        let stream = match conn {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ingress-proxy: transient tcp accept error: {e}");
                thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        let Some(guard) = try_acquire_conn(&active, limit) else {
            drop(stream);
            continue;
        };
        let srv = Arc::clone(&server);
        thread::spawn(move || {
            let _guard = guard;
            srv.handle_client(stream);
        });
    }
    Ok(())
}
