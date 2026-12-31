#![forbid(unsafe_code)]

use std::collections::BTreeMap;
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

use alembic_http1::{
    ACCEPT_ERROR_BACKOFF, ACCEPT_POLL_INTERVAL, DEFAULT_IO_TIMEOUT, DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_CONCURRENT_CONNS, HttpErr, MAX_HEADERS, OwnedHeaders, collect_connection_tokens,
    is_hop_by_hop, parse_response, read_head, reject_bare_lf_or_nul, relay_chunked_request_body,
    relay_request_body, try_acquire_conn, validate_headers, write_error,
};
use http::Method;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use alembic_http1::{MAX_HEADER_BYTES, MAX_HEADERS as EGRESS_MAX_HEADERS};
pub const DEFAULT_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(120);
pub const MAX_REQ_BODY_BYTES: u64 = DEFAULT_MAX_BODY_BYTES;
pub const MAX_RESP_BYTES: u64 = DEFAULT_MAX_BODY_BYTES;
const ALLOWED_METHODS: &[&str] = &["GET", "POST", "HEAD", "PUT", "DELETE", "CONNECT"];

// --- 1. Fail-Closed L7 Policy & Proxy-Side DNS / SSRF Defense ---

/// Host-side auth-header injection descriptor referencing a secret in `SecretVault`.
/// The secret is NEVER mounted into the guest VM; `egress-proxy` upgrades upstream to TLS
/// and injects `{header_name}: {value_prefix}{secret}` on requests to this exact target only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthHeaderSpec {
    pub header_name: String,
    #[serde(default)]
    pub value_prefix: String,
    pub secret_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedTarget {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub allow_connect: bool,
    #[serde(default)]
    pub force_tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header: Option<AuthHeaderSpec>,
}

/// Resolved in-memory auth header injected onto upstream TLS requests for one `(host, port)`.
#[derive(Clone)]
pub struct ResolvedAuthHeader {
    pub header_name: String,
    pub header_value: Zeroizing<String>,
}

impl ResolvedAuthHeader {
    pub fn from_prefix_and_secret(header_name: String, prefix: &str, secret: &str) -> Self {
        Self {
            header_name,
            header_value: Zeroizing::new(format!("{prefix}{secret}")),
        }
    }
}

/// Validate an HTTP header name intended for host-side auth injection.
/// Rejects empty, non-RFC7230 token characters, and framing/routing headers.
pub fn validate_injected_header_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("injected header_name must not be empty".into());
    }
    let valid_token_char = |b: u8| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    };
    if !name.bytes().all(valid_token_char) {
        return Err(format!("invalid HTTP header token name {name:?}"));
    }
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "host" | "content-length" | "transfer-encoding" | "connection" | "keep-alive" | "te"
    ) {
        return Err(format!("forbidden injected header name {name:?}"));
    }
    Ok(())
}

/// Validate an HTTP header value intended for host-side auth injection (zero CR/LF/NUL).
pub fn validate_injected_header_value(val: &str) -> Result<(), String> {
    if val
        .bytes()
        .any(|b| matches!(b, b'\r' | b'\n' | 0) || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err("injected header value contains forbidden control characters".into());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicy {
    pub policy_id: String,
    #[serde(default)]
    pub allowed_targets: Vec<AllowedTarget>,
}

impl EgressPolicy {
    /// Look up the matching allowlisted target (fail closed; raw IP literals always rejected).
    pub fn find_target(
        &self,
        raw_host: &str,
        port: u16,
        is_connect: bool,
    ) -> Option<&AllowedTarget> {
        let req = (port != 0)
            .then(|| normalize_domain_host(raw_host))
            .flatten()?;
        self.allowed_targets.iter().find(|t| {
            t.port == port
                && (!is_connect || t.allow_connect)
                && normalize_domain_host(&t.host).as_deref() == Some(req.as_str())
        })
    }

    /// Fail-closed check: empty allowlist denies everything; raw IP literals are always rejected.
    pub fn is_allowed(&self, raw_host: &str, port: u16, is_connect: bool) -> bool {
        self.find_target(raw_host, port, is_connect).is_some()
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

struct Request {
    method: Method,
    scheme_https: bool,
    host: String,
    port: u16,
    path: String,
    headers: OwnedHeaders,
    content_length: u64,
    request_chunked: bool,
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

    let (mut host_hdr, mut cl, mut request_chunked) = (None, None, false);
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
            if request_chunked || !val.eq_ignore_ascii_case("chunked") {
                return Err((400, "unsupported or duplicate Transfer-Encoding"));
            }
            request_chunked = true;
        }
    }
    if request_chunked && cl.is_some() {
        return Err((400, "conflicting Content-Length and Transfer-Encoding"));
    }

    let (hdr_host, hdr_port) =
        split_host_port(host_hdr.ok_or((400, "missing Host"))?).ok_or((400, "bad Host"))?;
    let eq_host = |a: &str, b: &str| {
        a.strip_suffix('.')
            .unwrap_or(a)
            .eq_ignore_ascii_case(b.strip_suffix('.').unwrap_or(b))
    };

    let (scheme_https, host, port, path) = if method == Method::CONNECT {
        if cl.is_some() || request_chunked {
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
        request_chunked,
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

fn is_same_origin_https_redirect(location: &str, norm_host: &str, port: u16) -> bool {
    let loc = location.trim();
    if loc.is_empty() || loc.contains('\\') {
        return false;
    }
    if loc.starts_with('/') && !loc.starts_with("//") {
        return true;
    }
    let Some(rest) = loc
        .strip_prefix("https://")
        .or_else(|| loc.strip_prefix("HTTPS://"))
    else {
        return false;
    };
    let auth = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    split_host_port(auth).is_some_and(|(h, p)| {
        normalize_domain_host(h).as_deref() == Some(norm_host) && p.unwrap_or(443) == port
    })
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

#[derive(Clone)]
pub struct ProxyConfig {
    pub policy: EgressPolicy,
    /// Optional additional trusted CA bundle (PEM) for deterministic offline TLS tests.
    pub extra_ca_pem: Option<Vec<u8>>,
    /// In-memory resolved auth headers keyed by normalized `(host, port)`.
    pub injected_headers: BTreeMap<(String, u16), ResolvedAuthHeader>,
    /// Test-only escape hatch for loopback mock upstreams. Never compiled into production builds.
    #[cfg(any(test, feature = "test-hooks"))]
    pub allow_private_ips_for_test: bool,
    pub io_timeout: Duration,
    /// Upstream read timeout while awaiting headers or streaming SSE chunks (defaults to 120s).
    pub idle_read_timeout: Duration,
    /// Maximum upstream HTTP response body size relayed per request (defaults to `MAX_RESP_BYTES`).
    pub max_resp_bytes: u64,
    /// Maximum concurrent client connections handled by the proxy server.
    pub max_concurrent: usize,
}

impl ProxyConfig {
    pub fn new(policy: EgressPolicy) -> Self {
        Self {
            policy,
            extra_ca_pem: None,
            injected_headers: BTreeMap::new(),
            #[cfg(any(test, feature = "test-hooks"))]
            allow_private_ips_for_test: false,
            io_timeout: DEFAULT_IO_TIMEOUT,
            idle_read_timeout: DEFAULT_IDLE_READ_TIMEOUT,
            max_resp_bytes: MAX_RESP_BYTES,
            max_concurrent: DEFAULT_MAX_CONCURRENT_CONNS,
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
    pub fn try_new(config: ProxyConfig, resolver: Arc<dyn DnsResolver>) -> io::Result<Self> {
        for hdr in config.injected_headers.values() {
            validate_injected_header_name(&hdr.header_name)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            validate_injected_header_value(&hdr.header_value)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        }
        for target in &config.policy.allowed_targets {
            if let Some(ref spec) = target.auth_header {
                validate_injected_header_name(&spec.header_name)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                validate_injected_header_value(&spec.value_prefix)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                if target.allow_connect {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "egress target '{}:{}' cannot combine allow_connect with auth_header",
                            target.host, target.port
                        ),
                    ));
                }
            }
        }
        let tls_config = build_tls_client_config(config.extra_ca_pem.as_deref())?;
        Ok(Self {
            config,
            resolver,
            tls_config: Some(tls_config),
        })
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn new(config: ProxyConfig, resolver: Arc<dyn DnsResolver>) -> Self {
        let tls_config = build_tls_client_config(config.extra_ca_pem.as_deref()).ok();
        Self {
            config,
            resolver,
            tls_config,
        }
    }

    #[cfg(any(test, feature = "test-hooks"))]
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
        let Some((head_bytes, leftover)) = read_head(client, 431)? else {
            return Ok(());
        };
        let req = parse_request(&head_bytes)?;
        let is_connect = req.method == Method::CONNECT;
        let norm_host = normalize_domain_host(&req.host)
            .ok_or((403, "raw IP literal or invalid host blocked"))?;
        let target = self
            .config
            .policy
            .find_target(&norm_host, req.port, is_connect)
            .ok_or((403, "target host/port not in egress allowlist"))?;
        let injected = self
            .config
            .injected_headers
            .get(&(norm_host.clone(), req.port));
        if is_connect && (target.auth_header.is_some() || injected.is_some()) {
            return Err((403, "CONNECT tunnel forbidden for auth-injected target"));
        }
        if target.auth_header.is_some() && injected.is_none() {
            return Err((502, "auth-injected target missing resolved secret"));
        }
        let use_tls = req.scheme_https || target.force_tls || injected.is_some();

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
        } else if use_tls {
            let _ = upstream.set_read_timeout(Some(self.config.idle_read_timeout));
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
                &ForwardCtx {
                    norm_host: &norm_host,
                    default_port: 443,
                    req: &req,
                    leftover: &leftover,
                    policy: &self.config.policy,
                    max_resp_bytes: self.config.max_resp_bytes,
                    injected,
                },
            )
        } else {
            let mut upstream = upstream;
            let _ = upstream.set_read_timeout(Some(self.config.idle_read_timeout));
            handle_http_over(
                client,
                &mut upstream,
                &ForwardCtx {
                    norm_host: &norm_host,
                    default_port: 80,
                    req: &req,
                    leftover: &leftover,
                    policy: &self.config.policy,
                    max_resp_bytes: self.config.max_resp_bytes,
                    injected: None,
                },
            )
        }
    }
}

pub fn serve_tcp(listener: TcpListener, server: Arc<ProxyServer>) -> io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    let limit = server.config.max_concurrent;
    for conn in listener.incoming() {
        let stream = match conn {
            Ok(s) => s,
            Err(e) => {
                eprintln!("egress-proxy: transient tcp accept error: {e}");
                thread::sleep(ACCEPT_ERROR_BACKOFF);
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

/// RAII handle owning a background Unix-socket egress proxy thread and optional socket path cleanup.
pub struct EgressProxyHandle {
    shutdown: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    socket_path: Option<std::path::PathBuf>,
}

impl EgressProxyHandle {
    pub fn spawn(listener: UnixListener, proxy: Arc<ProxyServer>) -> Self {
        Self::spawn_with_path(listener, proxy, None)
    }

    pub fn spawn_with_path(
        listener: UnixListener,
        proxy: Arc<ProxyServer>,
        socket_path: Option<std::path::PathBuf>,
    ) -> Self {
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            let _ = serve_unix_listener_until(listener, proxy, flag);
        });
        Self {
            shutdown,
            thread: Some(handle),
            socket_path,
        }
    }
}

impl Drop for EgressProxyHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        if let Some(path) = &self.socket_path {
            let _ = fs::remove_file(path);
        }
    }
}

pub fn serve_unix(path: &Path, server: Arc<ProxyServer>) -> io::Result<()> {
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let res = serve_unix_listener(listener, server);
    let _ = fs::remove_file(path);
    res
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
    let limit = server.config.max_concurrent;
    while !shutdown.load(Ordering::Acquire) {
        let stream = match listener.accept() {
            Ok((s, _)) => {
                let _ = s.set_nonblocking(false);
                s
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
                continue;
            }
            Err(e) => {
                eprintln!("egress-proxy: transient unix accept error: {e}");
                thread::sleep(ACCEPT_ERROR_BACKOFF);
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

struct ForwardCtx<'a> {
    norm_host: &'a str,
    default_port: u16,
    req: &'a Request,
    leftover: &'a [u8],
    policy: &'a EgressPolicy,
    max_resp_bytes: u64,
    injected: Option<&'a ResolvedAuthHeader>,
}

fn handle_http_over<S: ClientStream, U: Read + Write>(
    client: &mut S,
    upstream: &mut U,
    ctx: &ForwardCtx<'_>,
) -> Result<(), HttpErr> {
    let ForwardCtx {
        norm_host,
        default_port,
        req,
        leftover,
        policy,
        max_resp_bytes,
        injected,
    } = *ctx;
    let host_val = if req.port == default_port {
        norm_host.to_string()
    } else {
        format!("{norm_host}:{}", req.port)
    };
    let mut out = zeroize::Zeroizing::new(format!(
        "{} {} HTTP/1.1\r\nHost: {host_val}\r\nConnection: close\r\n",
        req.method, req.path
    ));
    let dyn_req_hop = collect_connection_tokens(&req.headers);
    for (k, v) in &req.headers {
        let skip_auth = injected.is_some_and(|hdr| k.eq_ignore_ascii_case(&hdr.header_name));
        let skip_te = req.request_chunked && k.eq_ignore_ascii_case("transfer-encoding");
        if !is_hop_by_hop(k, &dyn_req_hop)
            && !k.eq_ignore_ascii_case("host")
            && !skip_auth
            && !skip_te
        {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if req.request_chunked {
        out.push_str("Transfer-Encoding: chunked\r\n");
    }
    if let Some(hdr) = injected {
        out.push_str(&format!("{}: {}\r\n", hdr.header_name, *hdr.header_value));
    }
    out.push_str("\r\n");
    upstream
        .write_all(out.as_bytes())
        .map_err(|_| (502, "upstream write or TLS handshake failed"))?;
    if req.request_chunked {
        relay_chunked_request_body(leftover, client, upstream, MAX_REQ_BODY_BYTES)?;
    } else if req.content_length > 0 {
        relay_request_body(
            leftover,
            client,
            upstream,
            req.content_length,
            "upstream write failed",
            "body read error",
        )?;
    }
    let _ = upstream.flush();

    let (resp_head, resp_leftover) = read_head(upstream, 400)
        .map_err(|_| (502, "malformed upstream response or TLS error"))?
        .ok_or((502, "empty upstream response"))?;
    let (status, status_line, resp_headers) = parse_response(&resp_head)?;
    let code = status.as_u16();

    let (resp_cl, resp_te) = parse_response_framing(&resp_headers, max_resp_bytes)?;
    if (resp_cl.is_some() && resp_te) || resp_leftover.len() as u64 > max_resp_bytes {
        return Err((502, "invalid or oversized upstream response"));
    }

    if (300..=399).contains(&code) {
        let locs: Vec<&str> = resp_headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.as_str())
            .collect();
        if injected.is_some() {
            if locs.len() > 1
                || locs
                    .iter()
                    .any(|l| !is_same_origin_https_redirect(l, norm_host, req.port))
            {
                return Err((
                    403,
                    "redirect from auth-injected target to different origin blocked",
                ));
            }
        } else if locs.len() > 1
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
        && client.flush().is_ok()
        && req.method != Method::HEAD
        && code != 204
        && code != 304
    {
        let max_body = resp_cl.map_or(max_resp_bytes, |cl| cl.min(max_resp_bytes));
        let first = resp_leftover.len().min(max_body as usize);
        if (first == 0
            || (client.write_all(&resp_leftover[..first]).is_ok() && client.flush().is_ok()))
            && max_body > first as u64
        {
            let mut remaining = max_body - first as u64;
            let mut copied = 0u64;
            let mut buf = [0u8; 8192];
            while remaining > 0 {
                let want = (remaining as usize).min(buf.len());
                match upstream.read(&mut buf[..want]) {
                    Ok(0) => {
                        if let Some(cl) = resp_cl
                            && (first as u64 + copied) < cl
                        {
                            // Headers are already on the wire; close instead of injecting a second HTTP status.
                            eprintln!(
                                "egress-proxy: upstream response body truncated ({} of {cl} bytes)",
                                first as u64 + copied
                            );
                        }
                        break;
                    }
                    Ok(n) => {
                        if client.write_all(&buf[..n]).is_err() || client.flush().is_err() {
                            break;
                        }
                        copied += n as u64;
                        remaining -= n as u64;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        eprintln!("egress-proxy: upstream body relay error: {e}");
                        break;
                    }
                }
            }
        }
    }
    let _ = client.flush();
    Ok(())
}

fn parse_response_framing(
    headers: &[(String, String)],
    max_resp_bytes: u64,
) -> Result<(Option<u64>, bool), HttpErr> {
    let (mut cl, mut has_te) = (None, false);
    for (name, val) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            if cl.is_some() || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err((502, "invalid or duplicate upstream Content-Length"));
            }
            let parsed = val
                .parse::<u64>()
                .map_err(|_| (502, "bad upstream Content-Length"))?;
            if parsed > max_resp_bytes {
                return Err((502, "upstream response exceeds configured body limit"));
            }
            cl = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if has_te || !val.trim().eq_ignore_ascii_case("chunked") {
                return Err((502, "unsupported or duplicate upstream Transfer-Encoding"));
            }
            has_te = true;
        }
    }
    Ok((cl, has_te))
}
