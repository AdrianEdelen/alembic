//! Shared bounded HTTP/1.1 head parsing, header validation, hop-by-hop filtering, and worker caps.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http::{HeaderName, HeaderValue, StatusCode};

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HEADERS: usize = 128;
pub const DEFAULT_MAX_BODY_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_CONCURRENT_CONNS: usize = 64;
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(20);
pub const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(10);

pub const HOP_HEADERS: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
];

pub type HttpErr = (u16, &'static str);
pub type HeadBuf = (Vec<u8>, Vec<u8>);
pub type OwnedHeaders = Vec<(String, String)>;

/// Reads until `\r\n\r\n`, returning `(head_bytes, leftover_body_bytes)`.
/// Fails with `overflow_code` (e.g. `400` or `431`) if headers exceed `MAX_HEADER_BYTES`.
pub fn read_head<R: Read>(r: &mut R, overflow_code: u16) -> Result<Option<HeadBuf>, HttpErr> {
    let (mut buf, mut chunk) = (Vec::with_capacity(1024), [0u8; 1024]);
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let leftover = buf.split_off(pos + 4);
            return Ok(Some((buf, leftover)));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err((overflow_code, "headers exceed configured limit"));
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

pub fn reject_bare_lf_or_nul(raw: &[u8]) -> Result<(), HttpErr> {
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

pub fn validate_reason_phrase(reason: &str) -> Result<(), HttpErr> {
    if reason
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0x7f || (b < 0x20 && b != b'\t'))
    {
        return Err((502, "control character in HTTP status reason"));
    }
    Ok(())
}

pub fn validate_headers(parsed: &[httparse::Header<'_>]) -> Result<OwnedHeaders, HttpErr> {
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

pub fn parse_response(raw: &[u8]) -> Result<(StatusCode, String, OwnedHeaders), HttpErr> {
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
    validate_reason_phrase(reason)?;
    let status_line = format!("HTTP/1.{version} {} {reason}", status.as_u16());
    let headers = validate_headers(resp.headers).map_err(|_| (502, "invalid upstream headers"))?;
    Ok((status, status_line, headers))
}

pub fn write_error<W: Write>(w: &mut W, (code, msg): HttpErr) -> io::Result<()> {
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

pub fn collect_connection_tokens(headers: &[(String, String)]) -> Vec<&str> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, v)| v.split(',').map(str::trim).filter(|t| !t.is_empty()))
        .collect()
}

pub fn is_hop_by_hop(name: &str, dynamic: &[&str]) -> bool {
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

pub fn relay_request_body<R: Read, W: Write>(
    leftover: &[u8],
    client: &mut R,
    upstream: &mut W,
    content_length: u64,
    write_err_msg: &'static str,
    read_err_msg: &'static str,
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
                    .map_err(|_| (502, write_err_msg))?;
                total += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err((400, read_err_msg)),
        }
    }
    if total != content_length {
        return Err((400, "truncated request body"));
    }
    Ok(())
}

fn read_strict_crlf_line<R: Read>(r: &mut R, max_len: usize) -> Result<Vec<u8>, HttpErr> {
    let mut line = Vec::with_capacity(16);
    let mut byte = [0u8; 1];
    loop {
        if line.len() >= max_len {
            return Err((400, "chunk header line exceeds limit"));
        }
        match r.read(&mut byte) {
            Ok(0) => return Err((400, "unexpected EOF in chunk header")),
            Ok(_) => {
                if byte[0] == b'\r' {
                    let mut lf = [0u8; 1];
                    loop {
                        match r.read(&mut lf) {
                            Ok(0) => return Err((400, "unexpected EOF after CR in chunk header")),
                            Ok(_) if lf[0] == b'\n' => return Ok(line),
                            Ok(_) => return Err((400, "bare CR in chunk header")),
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => return Err((400, "failed reading chunk header")),
                        }
                    }
                }
                if byte[0] == b'\n' || byte[0] == 0 {
                    return Err((400, "bare LF or NUL in chunk header"));
                }
                line.push(byte[0]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err((400, "failed reading chunk header")),
        }
    }
}

/// Strictly decode a bounded HTTP/1.1 `Transfer-Encoding: chunked` request body and re-encode
/// canonically to `upstream`. Rejects chunk extensions, non-hex sizes, malformed CRLF,
/// non-empty trailers (smuggling), and total decoded payload exceeding `max_body_bytes`.
pub fn relay_chunked_request_body<R: Read, W: Write>(
    leftover: &[u8],
    client: &mut R,
    upstream: &mut W,
    max_body_bytes: u64,
) -> Result<(), HttpErr> {
    let mut chain = io::Cursor::new(leftover).chain(client);
    let mut buf = [0u8; 8192];
    let mut total = 0u64;

    loop {
        let size_line = read_strict_crlf_line(&mut chain, 64)?;
        if size_line.is_empty() || !size_line.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err((400, "invalid chunk size line"));
        }
        let size_str = std::str::from_utf8(&size_line).map_err(|_| (400, "invalid chunk size"))?;
        let chunk_len =
            u64::from_str_radix(size_str, 16).map_err(|_| (400, "chunk size overflow"))?;
        if chunk_len == 0 {
            let trailer = read_strict_crlf_line(&mut chain, 2)?;
            if !trailer.is_empty() {
                return Err((400, "chunked request trailers forbidden"));
            }
            upstream
                .write_all(b"0\r\n\r\n")
                .map_err(|_| (502, "upstream write failed"))?;
            return Ok(());
        }
        total = total
            .checked_add(chunk_len)
            .ok_or((413, "chunked request body exceeds limit"))?;
        if total > max_body_bytes {
            return Err((413, "chunked request body exceeds limit"));
        }

        write!(upstream, "{chunk_len:x}\r\n").map_err(|_| (502, "upstream write failed"))?;
        let mut rem = chunk_len;
        while rem > 0 {
            let want = (rem as usize).min(buf.len());
            match chain.read(&mut buf[..want]) {
                Ok(0) => return Err((400, "truncated chunk payload")),
                Ok(n) => {
                    upstream
                        .write_all(&buf[..n])
                        .map_err(|_| (502, "upstream write failed"))?;
                    rem -= n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err((400, "body read error")),
            }
        }
        let mut crlf = [0u8; 2];
        let mut got = 0;
        while got < 2 {
            match chain.read(&mut crlf[got..]) {
                Ok(0) => return Err((400, "truncated chunk terminator")),
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err((400, "body read error")),
            }
        }
        if crlf != *b"\r\n" {
            return Err((400, "missing CRLF after chunk payload"));
        }
        upstream
            .write_all(b"\r\n")
            .map_err(|_| (502, "upstream write failed"))?;
    }
}

pub struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn try_acquire_conn(active: &Arc<AtomicUsize>, max: usize) -> Option<ConnGuard> {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= max {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ConnGuard(Arc::clone(active))),
            Err(actual) => cur = actual,
        }
    }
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

    struct Rng(u64);
    impl Rng {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn pick(&mut self, max: usize) -> usize {
            (self.next_u64() as usize) % max
        }
    }

    #[test]
    fn http1_parsers_and_chunked_relay_fuzz_never_panic_and_reject_smuggling() {
        const PIECES: &[&[u8]] = &[
            b"HTTP/1.1 200 OK\r\n",
            b"Content-Length: 5\r\n",
            b"Transfer-Encoding: chunked\r\n",
            b"\r\n",
            b"\n",
            b"\r",
            b"\x00",
            b"5\r\nhello\r\n",
            b"5;ext=1\r\nhello\r\n",
            b"0\r\n\r\n",
            b"0\r\nX-Smuggle: 1\r\n\r\n",
            b"FFFFFFFFFFFFFFFF\r\n",
            b"-1\r\n",
            b" +5\r\n",
            b"Connection: keep-alive\r\n",
            b"Host: example.com\r\n",
        ];

        let mut rng = Rng(0x4854_5450_315F_465A);
        for _ in 0..500 {
            let mut buf = Vec::new();
            let parts = 1 + rng.pick(12);
            for _ in 0..parts {
                if rng.pick(6) == 0 {
                    let n = 1 + rng.pick(16);
                    for _ in 0..n {
                        buf.push((rng.next_u64() & 0xFF) as u8);
                    }
                } else {
                    buf.extend_from_slice(PIECES[rng.pick(PIECES.len())]);
                }
            }
            let _ = reject_bare_lf_or_nul(&buf);
            let _ = parse_response(&buf);
            let _ = read_head(&mut io::Cursor::new(&buf), 431);
            let mut sink = Vec::new();
            let _ = relay_chunked_request_body(&[], &mut io::Cursor::new(&buf), &mut sink, 1024);
        }

        // Explicit deterministic smuggling/limit rejections.
        let mut sink = Vec::new();
        assert_eq!(
            relay_chunked_request_body(
                b"5;ext=1\r\nhello\r\n0\r\n\r\n",
                &mut io::empty(),
                &mut sink,
                1024
            )
            .unwrap_err()
            .0,
            400
        );
        assert_eq!(
            relay_chunked_request_body(
                b"0\r\nX-Trail: evil\r\n\r\n",
                &mut io::empty(),
                &mut sink,
                1024
            )
            .unwrap_err()
            .0,
            400
        );
        assert_eq!(
            relay_chunked_request_body(
                b"a\r\n0123456789\r\n0\r\n\r\n",
                &mut io::empty(),
                &mut sink,
                5
            )
            .unwrap_err()
            .0,
            413
        );
        assert_eq!(
            relay_chunked_request_body(b"5\r\nhelloXX", &mut io::empty(), &mut sink, 1024)
                .unwrap_err()
                .0,
            400
        );
        assert!(reject_bare_lf_or_nul(b"HTTP/1.1 200 OK\n").is_err());
        assert!(reject_bare_lf_or_nul(b"HTTP/1.1 200 OK\rX").is_err());
        assert!(reject_bare_lf_or_nul(b"HTTP/1.1 200 OK\x00").is_err());
    }
}
