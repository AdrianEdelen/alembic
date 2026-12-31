//! Bounded HTTP/1.1 + rustls HTTPS client transport for OCI registry pulls.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;

use alembic_egress_proxy::build_tls_client_config;
use http::StatusCode;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};

use crate::OciError;
use crate::registry::types::{FetchOptions, ImageRef};

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
pub(crate) const MAX_META_BODY_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const STREAM_IO_BUF_BYTES: usize = 64 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;

pub(crate) struct RequestTarget {
    host: String,
    port: u16,
    use_https: bool,
    path: String,
}

impl RequestTarget {
    fn authority(&self) -> String {
        let default_port = if self.use_https { 443 } else { 80 };
        if self.port == default_port {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

struct GetRequest<'a> {
    target: &'a RequestTarget,
    accept: Option<&'a str>,
    bearer: Option<&'a str>,
    absolute_form: bool,
    max_body_bytes: u64,
}

pub(crate) struct HttpTransport {
    proxy: Option<(String, u16)>,
    target_host: String,
    target_port: u16,
    use_https: bool,
    extra_ca_pem: Option<Vec<u8>>,
    timeout: Duration,
    bearer_token: Mutex<Option<String>>,
}

impl HttpTransport {
    pub(crate) fn from_options(
        image_ref: &ImageRef,
        options: &FetchOptions,
    ) -> Result<Self, OciError> {
        let proxy = if let Some(proxy_raw) = &options.proxy_url {
            Some(parse_proxy_url(proxy_raw)?)
        } else if options.allow_direct {
            None
        } else {
            return Err(OciError::InvalidConfig(
                "HTTP_PROXY is not set and direct registry access is disabled (fail closed)"
                    .to_string(),
            ));
        };
        Ok(Self {
            proxy,
            target_host: image_ref.registry_host.clone(),
            target_port: image_ref.registry_port,
            use_https: image_ref.use_https,
            extra_ca_pem: options.extra_ca_pem.clone(),
            timeout: options.timeout,
            bearer_token: Mutex::new(None),
        })
    }

    pub(crate) fn get(
        &self,
        path: &str,
        accept: Option<&str>,
        max_body_bytes: u64,
    ) -> Result<Vec<u8>, OciError> {
        let mut buf = Vec::new();
        self.get_to_writer(path, accept, max_body_bytes, &mut buf)?;
        Ok(buf)
    }

    pub(crate) fn get_to_writer<W: Write>(
        &self,
        path: &str,
        accept: Option<&str>,
        max_body_bytes: u64,
        sink: &mut W,
    ) -> Result<u64, OciError> {
        let initial = RequestTarget {
            host: self.target_host.clone(),
            port: self.target_port,
            use_https: self.use_https,
            path: path.to_string(),
        };
        let token = self.bearer_token.lock().ok().and_then(|g| g.clone());
        match self.get_with_redirects(
            initial,
            accept,
            token.as_deref(),
            max_body_bytes,
            true,
            sink,
        ) {
            Ok(written) => Ok(written),
            Err(HttpFetchErr::Challenge(www_auth)) => {
                let fetched_token = self.fetch_bearer_token(&www_auth)?;
                if let Ok(mut g) = self.bearer_token.lock() {
                    *g = Some(fetched_token.clone());
                }
                let retry = RequestTarget {
                    host: self.target_host.clone(),
                    port: self.target_port,
                    use_https: self.use_https,
                    path: path.to_string(),
                };
                self.get_with_redirects(
                    retry,
                    accept,
                    Some(&fetched_token),
                    max_body_bytes,
                    false,
                    sink,
                )
                .map_err(HttpFetchErr::into_oci_err)
            }
            Err(other) => Err(other.into_oci_err()),
        }
    }

    fn fetch_bearer_token(&self, www_auth: &str) -> Result<String, OciError> {
        let (realm, service, scope) = parse_bearer_challenge(www_auth)?;
        let mut target = parse_absolute_url(&realm)?;
        let mut query_parts = Vec::new();
        if let Some(svc) = service {
            query_parts.push(format!("service={}", percent_encode_query(&svc)));
        }
        if let Some(sc) = scope {
            query_parts.push(format!("scope={}", percent_encode_query(&sc)));
        }
        if !query_parts.is_empty() {
            let sep = if target.path.contains('?') { '&' } else { '?' };
            target.path.push(sep);
            target.path.push_str(&query_parts.join("&"));
        }
        let mut body = Vec::new();
        self.get_with_redirects(
            target,
            Some("application/json"),
            None,
            MAX_META_BODY_BYTES,
            false,
            &mut body,
        )
        .map_err(HttpFetchErr::into_oci_err)?;
        let val: serde_json::Value = serde_json::from_slice(&body)?;
        val.get("token")
            .or_else(|| val.get("access_token"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty() && !s.bytes().any(|b| b.is_ascii_control()))
            .map(ToOwned::to_owned)
            .ok_or_else(|| OciError::Http {
                status: 401,
                message: "Bearer token response missing valid token".to_string(),
            })
    }

    fn get_with_redirects<W: Write>(
        &self,
        mut target: RequestTarget,
        accept: Option<&str>,
        bearer: Option<&str>,
        max_body_bytes: u64,
        allow_challenge: bool,
        sink: &mut W,
    ) -> Result<u64, HttpFetchErr> {
        let mut auth = bearer.map(ToOwned::to_owned);
        for hop in 0..=MAX_REDIRECT_HOPS {
            let outcome = self.send_once(&target, accept, auth.as_deref(), max_body_bytes, sink)?;
            match outcome {
                SingleResp::Ok(written) => return Ok(written),
                SingleResp::Redirect(loc) => {
                    if hop == MAX_REDIRECT_HOPS {
                        return Err(HttpFetchErr::Other(OciError::Http {
                            status: 302,
                            message: format!("exceeded {MAX_REDIRECT_HOPS} redirects"),
                        }));
                    }
                    let next = resolve_redirect(&target, &loc).map_err(HttpFetchErr::Other)?;
                    if should_strip_auth(&target, &next) {
                        auth = None;
                    }
                    target = next;
                }
                SingleResp::Unauthorized(www_auth) => {
                    // Allow a single token refresh per request when a cached Bearer token expires mid-pull.
                    return if allow_challenge
                        && let Some(chal) = www_auth
                        && chal.to_ascii_lowercase().starts_with("bearer ")
                    {
                        Err(HttpFetchErr::Challenge(chal))
                    } else {
                        Err(HttpFetchErr::Other(OciError::Http {
                            status: 401,
                            message: "401 Unauthorized".to_string(),
                        }))
                    };
                }
            }
        }
        Err(HttpFetchErr::Other(OciError::Http {
            status: 302,
            message: "redirect loop".to_string(),
        }))
    }

    fn send_once<W: Write>(
        &self,
        target: &RequestTarget,
        accept: Option<&str>,
        bearer: Option<&str>,
        max_body_bytes: u64,
        sink: &mut W,
    ) -> Result<SingleResp, HttpFetchErr> {
        let (conn_host, conn_port, use_proxy_form) = match &self.proxy {
            Some((ph, pp)) => (ph.as_str(), *pp, true),
            None => (target.host.as_str(), target.port, false),
        };
        let mut stream = connect_with_timeout(conn_host, conn_port, self.timeout)
            .map_err(HttpFetchErr::Other)?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        if target.use_https {
            if use_proxy_form {
                let connect_req = format!(
                    "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n\r\n",
                    target.host, target.port, target.host, target.port
                );
                stream
                    .write_all(connect_req.as_bytes())
                    .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;
                stream
                    .flush()
                    .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;
                let (head, _) = read_response_head(&mut stream).map_err(HttpFetchErr::Other)?;
                let parsed = parse_response_head(&head).map_err(HttpFetchErr::Other)?;
                if parsed.status != StatusCode::OK {
                    return Err(HttpFetchErr::Other(OciError::Http {
                        status: parsed.status.as_u16(),
                        message: format!("proxy CONNECT failed: {}", parsed.status_line),
                    }));
                }
            }
            let tls_cfg = build_tls_client_config(self.extra_ca_pem.as_deref())
                .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;
            let server_name = ServerName::try_from(target.host.clone()).map_err(|_| {
                HttpFetchErr::Other(OciError::InvalidRef(format!(
                    "invalid TLS SNI {:?}",
                    target.host
                )))
            })?;
            let conn = ClientConnection::new(tls_cfg, server_name).map_err(|e| {
                HttpFetchErr::Other(OciError::Http {
                    status: 0,
                    message: format!("TLS init failed: {e}"),
                })
            })?;
            let mut tls_stream = StreamOwned::new(conn, stream);
            self.send_get(
                &mut tls_stream,
                &GetRequest {
                    target,
                    accept,
                    bearer,
                    absolute_form: false,
                    max_body_bytes,
                },
                sink,
            )
        } else {
            self.send_get(
                &mut stream,
                &GetRequest {
                    target,
                    accept,
                    bearer,
                    absolute_form: use_proxy_form,
                    max_body_bytes,
                },
                sink,
            )
        }
    }

    fn send_get<S: Read + Write, W: Write>(
        &self,
        stream: &mut S,
        req_opts: &GetRequest<'_>,
        sink: &mut W,
    ) -> Result<SingleResp, HttpFetchErr> {
        let authority = req_opts.target.authority();
        let request_target = if req_opts.absolute_form {
            format!("http://{authority}{}", req_opts.target.path)
        } else {
            req_opts.target.path.clone()
        };

        let mut req =
            format!("GET {request_target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
        if let Some(acc) = req_opts.accept {
            req.push_str(&format!("Accept: {acc}\r\n"));
        }
        if let Some(tok) = req_opts.bearer {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;
        stream
            .flush()
            .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;

        read_http_response_to_writer(stream, req_opts.max_body_bytes, sink)
    }
}

enum SingleResp {
    Ok(u64),
    Redirect(String),
    Unauthorized(Option<String>),
}

enum HttpFetchErr {
    Challenge(String),
    Other(OciError),
}

impl HttpFetchErr {
    fn into_oci_err(self) -> OciError {
        match self {
            Self::Challenge(_) => OciError::Http {
                status: 401,
                message: "unexpected unretried Bearer challenge".to_string(),
            },
            Self::Other(e) => e,
        }
    }
}

struct ParsedHead {
    status: StatusCode,
    status_line: String,
    content_length: Option<u64>,
    is_chunked: bool,
    location: Option<String>,
    www_authenticate: Option<String>,
}

fn parse_absolute_url(url: &str) -> Result<RequestTarget, OciError> {
    let (use_https, rest, default_port) = if let Some(after) = url.strip_prefix("https://") {
        (true, after, 443u16)
    } else if let Some(after) = url.strip_prefix("http://") {
        (false, after, 80u16)
    } else {
        return Err(OciError::InvalidRef(format!(
            "unsupported URL scheme in {url:?}"
        )));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = parse_host_port(authority, default_port)?;
    Ok(RequestTarget {
        host,
        port,
        use_https,
        path: path.to_string(),
    })
}

fn resolve_redirect(base: &RequestTarget, location: &str) -> Result<RequestTarget, OciError> {
    if location.starts_with("http://") || location.starts_with("https://") {
        parse_absolute_url(location)
    } else if location.starts_with('/') {
        Ok(RequestTarget {
            host: base.host.clone(),
            port: base.port,
            use_https: base.use_https,
            path: location.to_string(),
        })
    } else {
        Err(OciError::Http {
            status: 302,
            message: format!("unsupported redirect Location {location:?}"),
        })
    }
}

fn parse_bearer_challenge(
    header: &str,
) -> Result<(String, Option<String>, Option<String>), OciError> {
    let rest = header.trim().get(7..).ok_or_else(|| OciError::Http {
        status: 401,
        message: "malformed Bearer WWW-Authenticate header".to_string(),
    })?;
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    let mut s = rest;
    while !s.is_empty() {
        s = s.trim_start_matches([',', ' ', '\t']);
        if s.is_empty() {
            break;
        }
        let Some((k, after_eq)) = s.split_once('=') else {
            break;
        };
        let key = k.trim().to_ascii_lowercase();
        let (val, remainder) = if let Some(quoted) = after_eq.strip_prefix('"') {
            let Some((inner, tail)) = quoted.split_once('"') else {
                return Err(OciError::Http {
                    status: 401,
                    message: "unterminated quote in Bearer challenge".to_string(),
                });
            };
            (inner, tail)
        } else {
            match after_eq.find(',') {
                Some(i) => (&after_eq[..i], &after_eq[i + 1..]),
                None => (after_eq, ""),
            }
        };
        match key.as_str() {
            "realm" => realm = Some(val.to_string()),
            "service" => service = Some(val.to_string()),
            "scope" => scope = Some(val.to_string()),
            _ => {}
        }
        s = remainder;
    }
    let realm = realm.ok_or_else(|| OciError::Http {
        status: 401,
        message: "Bearer challenge missing realm".to_string(),
    })?;
    Ok((realm, service, scope))
}

fn percent_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn parse_proxy_url(raw: &str) -> Result<(String, u16), OciError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OciError::InvalidConfig("empty HTTP_PROXY URL".to_string()));
    }
    let rest = if let Some(after) = trimmed.strip_prefix("http://") {
        after
    } else if trimmed.starts_with("https://") {
        return Err(OciError::InvalidConfig(
            "https:// HTTP_PROXY is unsupported; use local http:// proxy".to_string(),
        ));
    } else if trimmed.contains("://") {
        return Err(OciError::InvalidConfig(format!(
            "unsupported proxy scheme in {raw:?}"
        )));
    } else {
        trimmed
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    parse_host_port(authority, 80)
}

pub(crate) fn parse_host_port(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), OciError> {
    if authority.is_empty() || authority.contains(['@', '/', '\\', '?', '#', ' ', '\t']) {
        return Err(OciError::InvalidRef(format!(
            "invalid host:port authority {authority:?}"
        )));
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| {
            OciError::InvalidRef(format!("invalid port in authority {authority:?}"))
        })?;
        if h.is_empty() || port == 0 {
            return Err(OciError::InvalidRef(format!(
                "invalid host or zero port in {authority:?}"
            )));
        }
        Ok((h.to_string(), port))
    } else {
        Ok((authority.to_string(), default_port))
    }
}

fn read_response_head<R: Read>(reader: &mut R) -> Result<(Vec<u8>, Vec<u8>), OciError> {
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let tail = head.split_off(pos + 4);
            return Ok((head, tail));
        }
        if head.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(OciError::Http {
                status: 0,
                message: "HTTP response headers exceed 64 KiB".to_string(),
            });
        }
        let cap = (MAX_HTTP_HEADER_BYTES - head.len()).min(chunk.len());
        match reader.read(&mut chunk[..cap]) {
            Ok(0) => {
                return Err(OciError::Http {
                    status: 0,
                    message: "unexpected EOF reading HTTP response headers".to_string(),
                });
            }
            Ok(n) => head.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(OciError::Io(e)),
        }
    }
}

fn parse_response_head(head: &[u8]) -> Result<ParsedHead, OciError> {
    alembic_http1::reject_bare_lf_or_nul(head).map_err(|(_, msg)| OciError::Http {
        status: 0,
        message: msg.to_string(),
    })?;
    let mut hdr_buf = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut hdr_buf);
    let parsed_len = match resp.parse(head).map_err(|e| OciError::Http {
        status: 0,
        message: format!("malformed HTTP response: {e}"),
    })? {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => {
            return Err(OciError::Http {
                status: 0,
                message: "incomplete HTTP response headers".to_string(),
            });
        }
    };
    if parsed_len != head.len() {
        return Err(OciError::Http {
            status: 0,
            message: "trailing bytes in HTTP response head".to_string(),
        });
    }
    let version = resp.version.unwrap_or(1);
    let raw_code = resp.code.ok_or_else(|| OciError::Http {
        status: 0,
        message: "missing HTTP status code".to_string(),
    })?;
    let status = StatusCode::from_u16(raw_code).map_err(|_| OciError::Http {
        status: 0,
        message: format!("invalid HTTP status code {raw_code}"),
    })?;
    let reason = resp
        .reason
        .unwrap_or_else(|| status.canonical_reason().unwrap_or(""));
    alembic_http1::validate_reason_phrase(reason).map_err(|(_, msg)| OciError::Http {
        status: status.as_u16(),
        message: msg.to_string(),
    })?;
    let status_line = format!("HTTP/1.{version} {} {reason}", status.as_u16());

    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    let mut location: Option<String> = None;
    let mut www_authenticate: Option<String> = None;
    for h in resp.headers {
        let val = std::str::from_utf8(h.value)
            .map_err(|_| OciError::Http {
                status: status.as_u16(),
                message: "non-UTF-8 HTTP response header value".to_string(),
            })?
            .trim();
        if h.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(OciError::Http {
                    status: status.as_u16(),
                    message: "duplicate Content-Length header".to_string(),
                });
            }
            let cl = val.parse::<u64>().map_err(|_| OciError::Http {
                status: status.as_u16(),
                message: format!("invalid Content-Length {val:?}"),
            })?;
            content_length = Some(cl);
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            if is_chunked || !val.eq_ignore_ascii_case("chunked") {
                return Err(OciError::Http {
                    status: status.as_u16(),
                    message: format!("unsupported Transfer-Encoding {val:?}"),
                });
            }
            is_chunked = true;
        } else if h.name.eq_ignore_ascii_case("location") {
            location = Some(val.to_string());
        } else if h.name.eq_ignore_ascii_case("www-authenticate") {
            www_authenticate = Some(val.to_string());
        }
    }
    if is_chunked && content_length.is_some() {
        return Err(OciError::Http {
            status: status.as_u16(),
            message: "conflicting Content-Length and Transfer-Encoding headers".to_string(),
        });
    }
    Ok(ParsedHead {
        status,
        status_line,
        content_length,
        is_chunked,
        location,
        www_authenticate,
    })
}

fn read_http_response_to_writer<R: Read, W: Write>(
    reader: &mut R,
    max_body_bytes: u64,
    sink: &mut W,
) -> Result<SingleResp, HttpFetchErr> {
    let (head, leftover) = read_response_head(reader).map_err(HttpFetchErr::Other)?;
    let parsed = parse_response_head(&head).map_err(HttpFetchErr::Other)?;
    let status = parsed.status.as_u16();

    if matches!(status, 301 | 302 | 303 | 307 | 308)
        && let Some(loc) = parsed.location
    {
        return Ok(SingleResp::Redirect(loc));
    }
    if status == 401 {
        return Ok(SingleResp::Unauthorized(parsed.www_authenticate));
    }
    if status != 200 {
        let preview = String::from_utf8_lossy(&leftover[..leftover.len().min(256)]).into_owned();
        return Err(HttpFetchErr::Other(OciError::Http {
            status,
            message: if preview.is_empty() {
                parsed.status_line
            } else {
                format!("{}: {}", parsed.status_line, preview.trim())
            },
        }));
    }

    let mut combined = io::Cursor::new(leftover).chain(reader);
    if parsed.is_chunked {
        read_chunked_body_to_writer(&mut combined, max_body_bytes, sink)
            .map(SingleResp::Ok)
            .map_err(HttpFetchErr::Other)
    } else if let Some(cl) = parsed.content_length {
        if cl > max_body_bytes {
            return Err(HttpFetchErr::Other(OciError::Http {
                status,
                message: format!("response Content-Length {cl} exceeds limit {max_body_bytes}"),
            }));
        }
        let mut buf = vec![0u8; STREAM_IO_BUF_BYTES];
        let mut remaining = cl;
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            match combined.read(&mut buf[..want]) {
                Ok(0) => {
                    return Err(HttpFetchErr::Other(OciError::Http {
                        status,
                        message: format!(
                            "truncated HTTP response body ({} of {cl} bytes remaining)",
                            remaining
                        ),
                    }));
                }
                Ok(n) => {
                    sink.write_all(&buf[..n])
                        .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;
                    remaining -= n as u64;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(HttpFetchErr::Other(OciError::Http {
                        status,
                        message: format!("truncated HTTP response body: {e}"),
                    }));
                }
            }
        }
        Ok(SingleResp::Ok(cl))
    } else {
        let mut total = 0u64;
        let mut buf = vec![0u8; STREAM_IO_BUF_BYTES];
        loop {
            match combined.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total = total.saturating_add(n as u64);
                    if total > max_body_bytes {
                        return Err(HttpFetchErr::Other(OciError::Http {
                            status,
                            message: format!("HTTP response body exceeds limit {max_body_bytes}"),
                        }));
                    }
                    sink.write_all(&buf[..n])
                        .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(HttpFetchErr::Other(OciError::Io(e))),
            }
        }
        Ok(SingleResp::Ok(total))
    }
}

fn read_chunked_body_to_writer<R: Read, W: Write>(
    reader: &mut R,
    max_body_bytes: u64,
    sink: &mut W,
) -> Result<u64, OciError> {
    let mut total = 0u64;
    let mut buf = vec![0u8; STREAM_IO_BUF_BYTES];
    loop {
        let size_line = read_crlf_line(reader, 128)?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| OciError::Http {
            status: 200,
            message: format!("invalid chunked size {size_line:?}"),
        })?;
        if chunk_len == 0 {
            break;
        }
        if total
            .checked_add(chunk_len as u64)
            .is_none_or(|n| n > max_body_bytes)
        {
            return Err(OciError::Http {
                status: 200,
                message: format!("chunked response exceeds limit {max_body_bytes}"),
            });
        }
        let mut remaining = chunk_len;
        while remaining > 0 {
            let want = remaining.min(buf.len());
            reader.read_exact(&mut buf[..want])?;
            sink.write_all(&buf[..want])?;
            remaining -= want;
        }
        total += chunk_len as u64;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if crlf != *b"\r\n" {
            return Err(OciError::Http {
                status: 200,
                message: "missing CRLF after chunk payload".to_string(),
            });
        }
    }
    Ok(total)
}

fn read_crlf_line<R: Read>(reader: &mut R, max_len: usize) -> Result<String, OciError> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if buf.len() >= max_len {
            return Err(OciError::Http {
                status: 200,
                message: "chunk header line too long".to_string(),
            });
        }
        reader.read_exact(&mut byte)?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n") {
            buf.truncate(buf.len() - 2);
            return String::from_utf8(buf).map_err(|_| OciError::Http {
                status: 200,
                message: "non-UTF-8 chunk header line".to_string(),
            });
        }
    }
}

pub(crate) fn should_strip_auth(current: &RequestTarget, next: &RequestTarget) -> bool {
    next.host != current.host || next.port != current.port || (current.use_https && !next.use_https)
}

fn connect_with_timeout(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, OciError> {
    let addrs = (host, port).to_socket_addrs().map_err(|e| OciError::Http {
        status: 0,
        message: format!("resolve {host}:{port}: {e}"),
    })?;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(OciError::Http {
        status: 0,
        message: format!(
            "connect {host}:{port}: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no resolved addresses".to_string())
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_strip_auth_on_scheme_downgrade_or_origin_change() {
        let https_target = RequestTarget {
            use_https: true,
            host: "registry.example".into(),
            port: 443,
            path: "/v2/a".into(),
        };
        let same_https = RequestTarget {
            use_https: true,
            host: "registry.example".into(),
            port: 443,
            path: "/v2/b".into(),
        };
        let downgrade_http = RequestTarget {
            use_https: false,
            host: "registry.example".into(),
            port: 443,
            path: "/v2/b".into(),
        };
        let other_host = RequestTarget {
            use_https: true,
            host: "cdn.example".into(),
            port: 443,
            path: "/v2/b".into(),
        };
        assert!(!should_strip_auth(&https_target, &same_https));
        assert!(should_strip_auth(&https_target, &downgrade_http));
        assert!(should_strip_auth(&https_target, &other_host));
    }
}
