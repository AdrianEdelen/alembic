#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use http::{HeaderName, HeaderValue, Method, StatusCode};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HEADERS: usize = 128;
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

// --- 2. Audited HTTP/1.1 Parser (`httparse` + `http`) & Redirect Guard ---

type HttpErr = (u16, &'static str);
type HeadBuf = (Vec<u8>, Vec<u8>);
type OwnedHeaders = Vec<(String, String)>;

struct Request {
    method: Method,
    scheme_https: bool,
    host: String,
    port: u16,
    path: String,
    headers: OwnedHeaders,
    content_length: u64,
}

fn read_head<R: Read>(r: &mut R) -> Result<Option<HeadBuf>, HttpErr> {
    let (mut buf, mut chunk) = (Vec::with_capacity(1024), [0u8; 1024]);
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let leftover = buf.split_off(pos + 4);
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

fn reject_bare_lf_or_nul(raw: &[u8]) -> Result<(), HttpErr> {
    if raw.contains(&0) {
        return Err((400, "NUL byte in headers"));
    }
    for (i, &b) in raw.iter().enumerate() {
        if b == b'\n' && (i == 0 || raw[i - 1] != b'\r') {
            return Err((400, "bare LF in headers"));
        }
        if b == b'\r' && raw.get(i + 1) != Some(&b'\n') {
            return Err((400, "bare CR in headers"));
        }
    }
    Ok(())
}

fn validate_headers(parsed: &[httparse::Header<'_>]) -> Result<OwnedHeaders, HttpErr> {
    let mut out = Vec::with_capacity(parsed.len());
    for h in parsed {
        if HeaderName::from_bytes(h.name.as_bytes()).is_err() {
            return Err((400, "invalid header name"));
        }
        if h.value
            .iter()
            .any(|&b| b == b'\r' || b == b'\n' || b == 0x7f || (b < 0x20 && b != b'\t'))
        {
            return Err((400, "control character in header value"));
        }
        let val_str = std::str::from_utf8(h.value)
            .map_err(|_| (400, "non-UTF8 header value"))?
            .trim_matches([' ', '\t']);
        if HeaderValue::from_str(val_str).is_err() {
            return Err((400, "invalid header value"));
        }
        out.push((h.name.to_owned(), val_str.to_owned()));
    }
    Ok(out)
}

fn parse_request(raw: &[u8]) -> Result<Request, HttpErr> {
    reject_bare_lf_or_nul(raw)?;
    let mut hdr_buf = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut hdr_buf);
    let parsed_len = match req
        .parse(raw)
        .map_err(|_| (400, "malformed HTTP/1.1 request"))?
    {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => return Err((400, "incomplete HTTP/1.1 request")),
    };
    if parsed_len != raw.len() {
        return Err((400, "trailing bytes inside request head"));
    }
    if req.version != Some(1) {
        return Err((400, "only HTTP/1.1 is supported"));
    }
    let method_str = req.method.ok_or((400, "missing method"))?;
    if !ALLOWED_METHODS.contains(&method_str) {
        return Err((405, "unsupported HTTP method"));
    }
    let method = Method::from_bytes(method_str.as_bytes()).map_err(|_| (400, "invalid method"))?;
    let target = req.path.ok_or((400, "missing request target"))?;
    let headers = validate_headers(req.headers)?;

    let (mut host_hdr, mut cl) = (None, None);
    for (name, val) in &headers {
        if name.eq_ignore_ascii_case("host") {
            if host_hdr.replace(val.as_str()).is_some() {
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

    let (scheme_https, host, port, path) = if method == Method::CONNECT {
        if cl.is_some() {
            return Err((400, "CONNECT must not carry a body"));
        }
        let (h, Some(p)) = split_host_port(target).ok_or((400, "bad CONNECT target"))? else {
            return Err((400, "CONNECT requires port"));
        };
        if !eq_host(h, hdr_host) || hdr_port.is_some_and(|hp| hp != p) {
            return Err((400, "Host disagrees with CONNECT target"));
        }
        (false, h.to_owned(), p, String::new())
    } else if target.starts_with('/') {
        if target.starts_with("//") {
            return Err((400, "ambiguous origin-form target"));
        }
        (
            false,
            hdr_host.to_owned(),
            hdr_port.unwrap_or(80),
            target.to_owned(),
        )
    } else {
        let (is_https, def_port, rest) =
            if target.len() >= 7 && target[..7].eq_ignore_ascii_case("http://") {
                (false, 80u16, &target[7..])
            } else if target.len() >= 8 && target[..8].eq_ignore_ascii_case("https://") {
                (true, 443u16, &target[8..])
            } else {
                return Err((403, "only http:// and https:// schemes permitted"));
            };
        let (auth, path) = match rest.find(['/', '?']) {
            Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
            Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
            None => (rest, "/".to_string()),
        };
        let (h, p_opt) = split_host_port(auth).ok_or((400, "bad URI"))?;
        let p = p_opt.unwrap_or(def_port);
        if !eq_host(h, hdr_host) || hdr_port.unwrap_or(def_port) != p {
            return Err((400, "Host disagrees with request target"));
        }
        (is_https, h.to_owned(), p, path)
    };

    Ok(Request {
        method,
        scheme_https,
        host,
        port,
        path,
        headers,
        content_length: cl.unwrap_or(0),
    })
}

fn parse_response(raw: &[u8]) -> Result<(StatusCode, String, OwnedHeaders), HttpErr> {
    reject_bare_lf_or_nul(raw).map_err(|_| (502, "invalid upstream headers"))?;
    let mut hdr_buf = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut resp = httparse::Response::new(&mut hdr_buf);
    let parsed_len = match resp
        .parse(raw)
        .map_err(|_| (502, "malformed upstream response"))?
    {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => return Err((502, "incomplete upstream response")),
    };
    if parsed_len != raw.len() {
        return Err((502, "trailing bytes in upstream response head"));
    }
    let version = resp.version.ok_or((502, "missing upstream HTTP version"))?;
    let raw_code = resp.code.ok_or((502, "missing upstream status code"))?;
    let status = StatusCode::from_u16(raw_code).map_err(|_| (502, "invalid upstream status"))?;
    if status.as_u16() < 200 {
        return Err((502, "informational upstream status unsupported"));
    }
    let reason = resp
        .reason
        .unwrap_or_else(|| status.canonical_reason().unwrap_or(""));
    if reason
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0x7f || (b < 0x20 && b != b'\t'))
    {
        return Err((502, "control character in upstream status reason"));
    }
    let status_line = format!("HTTP/1.{version} {} {reason}", status.as_u16());
    let headers = validate_headers(resp.headers).map_err(|_| (502, "invalid upstream headers"))?;
    Ok((status, status_line, headers))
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
    let reason = StatusCode::from_u16(code)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Bad Gateway");
    write!(
        w,
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{msg}\n",
        msg.len() + 1
    )?;
    w.flush()
}

// --- 3. TLS Client Config & Proxy Server ---

pub fn build_tls_client_config(extra_ca_pem: Option<&[u8]>) -> io::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = extra_ca_pem {
        let mut cursor = BufReader::new(pem);
        let certs: Vec<_> =
            rustls_pemfile::certs(&mut cursor).collect::<Result<Vec<_>, io::Error>>()?;
        if certs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "extra_ca_pem contains no PEM certificates",
            ));
        }
        let (added, _) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "extra_ca_pem contained no valid certificates",
            ));
        }
    }
    #[expect(
        deprecated,
        reason = "ring provider intentionally used for compact offline Nix builds"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub policy: EgressPolicy,
    /// Optional additional trusted CA bundle (PEM) for deterministic offline TLS tests.
    pub extra_ca_pem: Option<Vec<u8>>,
    /// Test-only escape hatch for loopback mock upstreams. Never compiled into production builds.
    #[cfg(any(test, feature = "test-hooks"))]
    pub allow_private_ips_for_test: bool,
    pub io_timeout: Duration,
}

impl ProxyConfig {
    pub fn new(policy: EgressPolicy) -> Self {
        Self {
            policy,
            extra_ca_pem: None,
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
    tls_config: Option<Arc<ClientConfig>>,
}

impl ProxyServer {
    pub fn new(config: ProxyConfig, resolver: Arc<dyn DnsResolver>) -> Self {
        let tls_config = build_tls_client_config(config.extra_ca_pem.as_deref()).ok();
        Self {
            config,
            resolver,
            tls_config,
        }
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
        let is_connect = req.method == Method::CONNECT;
        let norm_host = normalize_domain_host(&req.host)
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
        } else if req.scheme_https {
            let tls_cfg = self
                .tls_config
                .clone()
                .ok_or((502, "TLS client configuration invalid"))?;
            let server_name =
                ServerName::try_from(norm_host.clone()).map_err(|_| (403, "invalid TLS SNI"))?;
            let conn = ClientConnection::new(tls_cfg, server_name)
                .map_err(|_| (502, "failed initializing TLS connection"))?;
            let mut tls_stream = StreamOwned::new(conn, upstream);
            handle_http_over(
                client,
                &mut tls_stream,
                &norm_host,
                443,
                &req,
                &leftover,
                &self.config.policy,
            )
        } else {
            let mut upstream = upstream;
            handle_http_over(
                client,
                &mut upstream,
                &norm_host,
                80,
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

fn handle_http_over<S: ClientStream, U: Read + Write>(
    client: &mut S,
    upstream: &mut U,
    norm_host: &str,
    default_port: u16,
    req: &Request,
    leftover: &[u8],
    policy: &EgressPolicy,
) -> Result<(), HttpErr> {
    let host_val = if req.port == default_port {
        norm_host.to_string()
    } else {
        format!("{norm_host}:{}", req.port)
    };
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {host_val}\r\nConnection: close\r\n",
        req.method, req.path
    );
    let dyn_req_hop = collect_connection_tokens(&req.headers);
    for (k, v) in &req.headers {
        if !is_hop_by_hop(k, &dyn_req_hop) && !k.eq_ignore_ascii_case("host") {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str("\r\n");
    upstream
        .write_all(out.as_bytes())
        .map_err(|_| (502, "upstream write or TLS handshake failed"))?;
    if req.content_length > 0 {
        relay_request_body(leftover, client, upstream, req.content_length)?;
    }
    let _ = upstream.flush();

    let (resp_head, resp_leftover) = read_head(upstream)
        .map_err(|_| (502, "malformed upstream response or TLS error"))?
        .ok_or((502, "empty upstream response"))?;
    let (status, status_line, resp_headers) = parse_response(&resp_head)?;
    let code = status.as_u16();

    let (resp_cl, resp_te) = parse_response_framing(&resp_headers)?;
    if (resp_cl.is_some() && resp_te) || resp_leftover.len() as u64 > MAX_RESP_BYTES {
        return Err((502, "invalid or oversized upstream response"));
    }

    if (300..=399).contains(&code) {
        let locs: Vec<&str> = resp_headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.as_str())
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
    for (k, v) in &resp_headers {
        if !is_hop_by_hop(k, &dyn_resp_hop) {
            resp_out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    resp_out.push_str("Connection: close\r\n\r\n");
    if client.write_all(resp_out.as_bytes()).is_ok()
        && req.method != Method::HEAD
        && code != 204
        && code != 304
    {
        let max_body = resp_cl.map_or(MAX_RESP_BYTES, |cl| cl.min(MAX_RESP_BYTES));
        let first = resp_leftover.len().min(max_body as usize);
        if (first == 0 || client.write_all(&resp_leftover[..first]).is_ok())
            && max_body > first as u64
        {
            let remaining = max_body - first as u64;
            match io::copy(&mut upstream.take(remaining), client) {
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

fn parse_response_framing(headers: &[(String, String)]) -> Result<(Option<u64>, bool), HttpErr> {
    let (mut cl, mut has_te) = (None, false);
    for (name, val) in headers {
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

fn collect_connection_tokens(headers: &[(String, String)]) -> Vec<&str> {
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
