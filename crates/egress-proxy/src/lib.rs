#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_REQ_BODY_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_RESP_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CONCURRENT_CONNS: usize = 64;
const ALLOWED_METHODS: &[&str] = &["GET", "POST", "HEAD", "PUT", "DELETE", "CONNECT"];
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

// --- 1. Fail-Closed L7 Policy & Proxy-Side DNS / SSRF Defense ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedTarget {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub allow_connect: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicy {
    pub policy_id: String,
    #[serde(default)]
    pub allowed_targets: Vec<AllowedTarget>,
}

impl EgressPolicy {
    /// Fail-closed check: empty allowlist denies everything; raw IP literals are always rejected.
    pub fn is_allowed(&self, raw_host: &str, port: u16, is_connect: bool) -> bool {
        let Some(req) = (port != 0)
            .then(|| normalize_domain_host(raw_host))
            .flatten()
        else {
            return false;
        };
        self.allowed_targets.iter().any(|t| {
            t.port == port
                && (!is_connect || t.allow_connect)
                && normalize_domain_host(&t.host).as_deref() == Some(req.as_str())
        })
    }
}

/// Normalizes a DNS hostname (lowercase, optional single trailing dot) and rejects
/// all raw or obfuscated IP literals (IPv4 dotted, IPv6, integer/octal/hex/shorthand IPv4).
pub fn normalize_domain_host(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.contains([':', '[', ']', '@', '/', '\\', '%', ' ', '\t']) {
        return None;
    }
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.ends_with('.') {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.parse::<IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = lower.split('.').collect();
    let valid_label = |l: &&str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let is_c_num = |l: &&str| match l.strip_prefix("0x") {
        Some(hex) => !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => l.bytes().all(|b| b.is_ascii_digit()),
    };
    if !labels.iter().all(valid_label)
        || (labels.len() <= 4 && labels.iter().all(is_c_num))
        || labels
            .last()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(lower)
}

/// Rejects loopback, RFC1918, link-local/metadata, CGNAT, unspecified, multicast, broadcast,
/// reserved, docs, unique-local IPv6, and private IPv4-mapped IPv6.
pub fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => {
                let s = v6.segments();
                // Allow only global unicast (2000::/3), excluding docs (2001:db8::/32),
                // 6to4 (2002::/16), and IETF special-purpose / Teredo (2001::/23).
                (s[0] & 0xe000) == 0x2000
                    && !(s[0] == 0x2001 && s[1] == 0x0db8)
                    && !(s[0] == 0x2001 && (s[1] & 0xfe00) == 0x0000)
                    && s[0] != 0x2002
            }
        },
    }
}

fn is_public_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127 | 224..=255, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0 | 2)
            | (192, 168, _)
            | (198, 18 | 19, _)
            | (198, 51, 100)
            | (203, 0, 113)
    )
}

pub trait DnsResolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<IpAddr>>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        Ok((host, port).to_socket_addrs()?.map(|a| a.ip()).collect())
    }
}

impl<F: Fn(&str, u16) -> io::Result<Vec<IpAddr>> + Send + Sync> DnsResolver for F {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        self(host, port)
    }
}

// --- 2. Hardened HTTP/1.1 Parser & Redirect Guard ---

type HttpErr = (u16, &'static str);
type HeadBuf = (Vec<u8>, Vec<u8>);
type Headers<'a> = Vec<(&'a str, &'a str)>;

struct Request<'a> {
    method: &'a str,
    host: &'a str,
    port: u16,
    path: String,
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
            return Err((400, "headers exceed 16 KiB limit"));
        }
        let cap = (MAX_HEADER_BYTES - buf.len()).min(chunk.len());
        match r.read(&mut chunk[..cap]) {
            Ok(0) if buf.is_empty() => return Ok(None),
            Ok(0) => return Err((400, "unexpected EOF in headers")),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err((400, "failed reading request")),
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

fn parse_request(raw: &[u8]) -> Result<Request<'_>, HttpErr> {
    let (start, headers) = parse_lines(raw)?;
    let parts: Vec<&str> = start.split(' ').collect();
    let [method, target, "HTTP/1.1"] = parts.as_slice() else {
        return Err((400, "invalid request line or HTTP version"));
    };
    if !ALLOWED_METHODS.contains(method) {
        return Err((405, "unsupported HTTP method"));
    }
    let (mut host_hdr, mut cl) = (None, None);
    for &(name, val) in &headers {
        if name.eq_ignore_ascii_case("host") {
            if host_hdr.replace(val).is_some() {
                return Err((400, "multiple Host headers"));
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            if cl.is_some() || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err((400, "invalid or duplicate Content-Length"));
            }
            let parsed = val
                .parse::<u64>()
                .map_err(|_| (400, "bad Content-Length"))?;
            if parsed > MAX_REQ_BODY_BYTES {
                return Err((413, "request body exceeds limit"));
            }
            cl = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err((400, "Transfer-Encoding forbidden"));
        }
    }
    let (hdr_host, hdr_port) =
        split_host_port(host_hdr.ok_or((400, "missing Host"))?).ok_or((400, "bad Host"))?;
    let eq_host = |a: &str, b: &str| {
        a.strip_suffix('.')
            .unwrap_or(a)
            .eq_ignore_ascii_case(b.strip_suffix('.').unwrap_or(b))
    };
    let (host, port, path) = if *method == "CONNECT" {
        if cl.is_some() {
            return Err((400, "CONNECT must not carry a body"));
        }
        let (h, Some(p)) = split_host_port(target).ok_or((400, "bad CONNECT target"))? else {
            return Err((400, "CONNECT requires port"));
        };
        if !eq_host(h, hdr_host) || hdr_port.is_some_and(|hp| hp != p) {
            return Err((400, "Host disagrees with CONNECT target"));
        }
        (h, p, String::new())
    } else if target.starts_with('/') {
        if target.starts_with("//") {
            return Err((400, "ambiguous origin-form target"));
        }
        (hdr_host, hdr_port.unwrap_or(80), (*target).to_string())
    } else {
        if target.len() < 7 || !target[..7].eq_ignore_ascii_case("http://") {
            return Err((403, "only http:// scheme permitted"));
        }
        let rest = &target[7..];
        let (auth, path) = match rest.find(['/', '?']) {
            Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
            Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
            None => (rest, "/".to_string()),
        };
        let (h, p_opt) = split_host_port(auth).ok_or((400, "bad URI"))?;
        let p = p_opt.unwrap_or(80);
        if !eq_host(h, hdr_host) || hdr_port.unwrap_or(80) != p {
            return Err((400, "Host disagrees with request target"));
        }
        (h, p, path)
    };
    Ok(Request {
        method,
        host,
        port,
        path,
        headers,
        content_length: cl.unwrap_or(0),
    })
}

fn split_host_port(auth: &str) -> Option<(&str, Option<u16>)> {
    if auth.is_empty() || auth.contains(['@', '/', '\\', '?', '#', ' ', '\t']) {
        return None;
    }
    let port = |s: &str| {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u16>().ok().filter(|&p| p != 0))
            .flatten()
    };
    if auth.starts_with('[') {
        let close = auth.find(']')?;
        let (h, rest) = (&auth[..=close], &auth[close + 1..]);
        return if rest.is_empty() {
            Some((h, None))
        } else {
            Some((h, Some(port(rest.strip_prefix(':')?)?)))
        };
    }
    match auth.bytes().filter(|&b| b == b':').count() {
        0 => Some((auth, None)),
        1 => {
            let (h, p) = auth.split_once(':')?;
            (!h.is_empty()).then(|| Some((h, Some(port(p)?)))).flatten()
        }
        _ => Some((auth, None)),
    }
}

pub fn is_redirect_location_allowed(location: &str, policy: &EgressPolicy) -> bool {
    let loc = location.trim();
    if loc.is_empty() || loc.contains('\\') {
        return false;
    }
    if loc.starts_with('/') && !loc.starts_with("//") {
        return true;
    }
    let (def_port, rest) = if let Some(r) = loc.strip_prefix("//") {
        (80, r)
    } else if let Some((scheme, after)) = loc.split_once("://") {
        if scheme.eq_ignore_ascii_case("http") {
            (80, after)
        } else if scheme.eq_ignore_ascii_case("https") {
            (443, after)
        } else {
            return false;
        }
    } else {
        return !loc.contains(':');
    };
    let auth = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    split_host_port(auth).is_some_and(|(h, p)| {
        normalize_domain_host(h).is_some() && policy.is_allowed(h, p.unwrap_or(def_port), false)
    })
}

fn write_error<W: Write>(w: &mut W, (code, msg): HttpErr) -> io::Result<()> {
    let reason = match code {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Bad Gateway",
    };
    write!(
        w,
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{msg}\n",
        msg.len() + 1
    )?;
    w.flush()
}

// --- 3. Proxy Server (TCP + Unix Socket Listeners) ---

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub policy: EgressPolicy,
    /// Test-only escape hatch for loopback mock upstreams. Never compiled into production builds.
    #[cfg(any(test, feature = "test-hooks"))]
    pub allow_private_ips_for_test: bool,
    pub io_timeout: Duration,
}

impl ProxyConfig {
    pub fn new(policy: EgressPolicy) -> Self {
        Self {
            policy,
            #[cfg(any(test, feature = "test-hooks"))]
            allow_private_ips_for_test: false,
            io_timeout: Duration::from_secs(10),
        }
    }

    fn allow_private_ips(&self) -> bool {
        #[cfg(any(test, feature = "test-hooks"))]
        {
            self.allow_private_ips_for_test
        }
        #[cfg(not(any(test, feature = "test-hooks")))]
        {
            false
        }
    }
}

pub struct ProxyServer {
    config: ProxyConfig,
    resolver: Arc<dyn DnsResolver>,
}

impl ProxyServer {
    pub fn new(config: ProxyConfig, resolver: Arc<dyn DnsResolver>) -> Self {
        Self { config, resolver }
    }

    pub fn with_system_dns(config: ProxyConfig) -> Self {
        Self::new(config, Arc::new(SystemDnsResolver))
    }

    fn handle_client<S: ClientStream>(&self, mut client: S) {
        client.set_timeouts(self.config.io_timeout);
        if let Err(err) = self.serve_one(&mut client) {
            let _ = write_error(&mut client, err);
        }
    }

    fn serve_one<S: ClientStream>(&self, client: &mut S) -> Result<(), HttpErr> {
        let Some((head_bytes, leftover)) = read_head(client)? else {
            return Ok(());
        };
        let req = parse_request(&head_bytes)?;
        let is_connect = req.method == "CONNECT";
        let norm_host = normalize_domain_host(req.host)
            .ok_or((403, "raw IP literal or invalid host blocked"))?;
        if !self
            .config
            .policy
            .is_allowed(&norm_host, req.port, is_connect)
        {
            return Err((403, "target host/port not in egress allowlist"));
        }

        // Resolve DNS proxy-side AFTER allowlist validation, then connect to validated IP.
        let ips = self
            .resolver
            .resolve(&norm_host, req.port)
            .map_err(|_| (502, "upstream DNS resolution failed"))?;
        if ips.is_empty() {
            return Err((502, "upstream DNS returned no addresses"));
        }
        if !self.config.allow_private_ips() && ips.iter().any(|&ip| !is_public_routable_ip(ip)) {
            return Err((403, "resolved IP blocked by SSRF policy"));
        }

        let upstream = ips
            .iter()
            .find_map(|&ip| {
                let s = TcpStream::connect_timeout(
                    &SocketAddr::new(ip, req.port),
                    self.config.io_timeout,
                )
                .ok()?;
                s.set_timeouts(self.config.io_timeout);
                Some(s)
            })
            .ok_or((502, "failed to connect to upstream"))?;

        if is_connect {
            handle_connect(client, upstream, &leftover)
        } else {
            handle_http(
                client,
                upstream,
                &norm_host,
                &req,
                &leftover,
                &self.config.policy,
            )
        }
    }
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn(active: &Arc<AtomicUsize>) -> Option<ConnGuard> {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= MAX_CONCURRENT_CONNS {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ConnGuard(Arc::clone(active))),
            Err(actual) => cur = actual,
        }
    }
}

pub fn serve_tcp(listener: TcpListener, server: Arc<ProxyServer>) -> io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let stream = match conn {
            Ok(s) => s,
            Err(e) => {
                eprintln!("egress-proxy: transient tcp accept error: {e}");
                thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        let Some(guard) = try_acquire_conn(&active) else {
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

pub fn serve_unix(path: &Path, server: Arc<ProxyServer>) -> io::Result<()> {
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    serve_unix_listener(listener, server)
}

pub fn serve_unix_listener(listener: UnixListener, server: Arc<ProxyServer>) -> io::Result<()> {
    serve_unix_listener_until(listener, server, Arc::new(AtomicBool::new(false)))
}

pub fn serve_unix_listener_until(
    listener: UnixListener,
    server: Arc<ProxyServer>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let active = Arc::new(AtomicUsize::new(0));
    while !shutdown.load(Ordering::Acquire) {
        let stream = match listener.accept() {
            Ok((s, _)) => {
                let _ = s.set_nonblocking(false);
                s
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
            Err(e) => {
                eprintln!("egress-proxy: transient unix accept error: {e}");
                thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        let Some(guard) = try_acquire_conn(&active) else {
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

trait ClientStream: Read + Write + Send + 'static {
    fn set_timeouts(&self, d: Duration);
    fn try_clone_stream(&self) -> io::Result<Self>
    where
        Self: Sized;
    fn shutdown_write(&self);
}

macro_rules! impl_stream {
    ($t:ty) => {
        impl ClientStream for $t {
            fn set_timeouts(&self, d: Duration) {
                let _ = self.set_read_timeout(Some(d));
                let _ = self.set_write_timeout(Some(d));
            }
            fn try_clone_stream(&self) -> io::Result<Self> {
                self.try_clone()
            }
            fn shutdown_write(&self) {
                let _ = self.shutdown(Shutdown::Write);
            }
        }
    };
}
impl_stream!(TcpStream);
impl_stream!(UnixStream);

fn handle_connect<S: ClientStream>(
    client: &mut S,
    mut upstream: TcpStream,
    leftover: &[u8],
) -> Result<(), HttpErr> {
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .and_then(|_| client.flush())
        .map_err(|_| (502, "failed writing CONNECT response"))?;
    if !leftover.is_empty() && upstream.write_all(leftover).is_err() {
        return Ok(());
    }
    let (Ok(mut cr), Ok(mut ur)) = (client.try_clone_stream(), upstream.try_clone()) else {
        return Ok(());
    };
    let c2u = thread::spawn(move || {
        let _ = io::copy(&mut cr, &mut upstream);
        upstream.shutdown_write();
    });
    let _ = io::copy(&mut ur, client);
    client.shutdown_write();
    let _ = c2u.join();
    Ok(())
}

fn handle_http<S: ClientStream>(
    client: &mut S,
    mut upstream: TcpStream,
    norm_host: &str,
    req: &Request<'_>,
    leftover: &[u8],
    policy: &EgressPolicy,
) -> Result<(), HttpErr> {
    let host_val = if req.port == 80 {
        norm_host.to_string()
    } else {
        format!("{norm_host}:{}", req.port)
    };
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {host_val}\r\nConnection: close\r\n",
        req.method, req.path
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
        .map_err(|_| (502, "upstream write failed"))?;
    if req.content_length > 0 {
        relay_request_body(leftover, client, &mut upstream, req.content_length)?;
    }
    let _ = upstream.flush();

    let (resp_head, resp_leftover) = read_head(&mut upstream)
        .map_err(|_| (502, "malformed upstream response"))?
        .ok_or((502, "empty upstream response"))?;
    let (status_line, resp_headers) =
        parse_lines(&resp_head).map_err(|_| (502, "invalid upstream headers"))?;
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
        .ok_or((502, "invalid upstream status"))?;

    let (resp_cl, resp_te) = parse_response_framing(&resp_headers)?;
    if (resp_cl.is_some() && resp_te) || resp_leftover.len() as u64 > MAX_RESP_BYTES {
        return Err((502, "invalid or oversized upstream response"));
    }

    if (300..=399).contains(&code) {
        let locs: Vec<&str> = resp_headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| *v)
            .collect();
        if locs.len() > 1
            || locs
                .iter()
                .any(|l| !is_redirect_location_allowed(l, policy))
        {
            return Err((403, "redirect to disallowed host blocked"));
        }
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
                    if let Some(cl) = resp_cl
                        && (first as u64 + copied) < cl
                    {
                        eprintln!(
                            "egress-proxy: upstream response body truncated ({} of {cl} bytes)",
                            first as u64 + copied
                        );
                    }
                }
                Err(e) => {
                    eprintln!("egress-proxy: upstream body relay error: {e}");
                }
            }
        }
    }
    let _ = client.flush();
    Ok(())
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
                    .map_err(|_| (502, "upstream write failed"))?;
                total += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err((400, "body read error")),
        }
    }
    if total != content_length {
        return Err((400, "truncated request body"));
    }
    Ok(())
}

fn parse_response_framing(headers: &[(&str, &str)]) -> Result<(Option<u64>, bool), HttpErr> {
    let (mut cl, mut has_te) = (None, false);
    for &(name, val) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            if cl.is_some() || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err((502, "invalid or duplicate upstream Content-Length"));
            }
            let parsed = val
                .parse::<u64>()
                .map_err(|_| (502, "bad upstream Content-Length"))?;
            if parsed > MAX_RESP_BYTES {
                return Err((502, "upstream response exceeds 16 MiB limit"));
            }
            cl = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
        }
    }
    Ok((cl, has_te))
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
    // Never allow client/upstream Connection tokens to strip framing or Host headers (CL.0 smuggling).
    if name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("host")
    {
        return false;
    }
    dynamic.iter().any(|h| name.eq_ignore_ascii_case(h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_by_hop_never_strips_framing_or_host_headers() {
        let dyn_toks = [
            "content-length",
            "transfer-encoding",
            "host",
            "x-custom-hop",
        ];
        assert!(!is_hop_by_hop("Content-Length", &dyn_toks));
        assert!(!is_hop_by_hop("Transfer-Encoding", &dyn_toks));
        assert!(!is_hop_by_hop("Host", &dyn_toks));
        assert!(is_hop_by_hop("X-Custom-Hop", &dyn_toks));
        assert!(is_hop_by_hop("Connection", &dyn_toks));
    }
}
