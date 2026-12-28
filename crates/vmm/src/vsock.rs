//! Host-side Cloud Hypervisor `vsock` client over Unix domain socket.
//!
//! Cloud Hypervisor exposes guest `AF_VSOCK` services through a host Unix socket.
//! Opening a host-to-guest stream sends `CONNECT <guest_port>\n` and expects
//! `OK <local_port>\n` before switching to raw stream bytes.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::VmmError;

const MAX_VSOCK_HANDSHAKE_BYTES: u64 = 256;
const MAX_VSOCK_RESP_BYTES: u64 = 4 * 1024 * 1024;

/// Format the Cloud Hypervisor host-to-guest vsock handshake line.
pub fn format_connect_request(guest_port: u32) -> String {
    format!("CONNECT {guest_port}\n")
}

/// Parse Cloud Hypervisor's `OK <local_port>\n` handshake reply.
pub fn parse_connect_response(line: &str) -> Result<u32, VmmError> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("OK ").ok_or_else(|| {
        VmmError::VsockProtocol(format!("unexpected handshake reply: {trimmed:?}"))
    })?;
    rest.parse::<u32>()
        .map_err(|_| VmmError::VsockProtocol(format!("invalid local port in reply: {trimmed:?}")))
}

/// Open a raw stream to `guest_port` through Cloud Hypervisor's host `vsock` Unix socket.
pub fn vsock_connect(socket_path: &Path, guest_port: u32) -> Result<UnixStream, VmmError> {
    if guest_port == 0 {
        return Err(VmmError::InvalidConfig(
            "vsock guest port must be > 0".into(),
        ));
    }
    let mut stream = UnixStream::connect(socket_path).map_err(|e| {
        VmmError::Io(format!(
            "connect vsock socket {}: {e}",
            socket_path.display()
        ))
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let req = format_connect_request(guest_port);
    stream
        .write_all(req.as_bytes())
        .map_err(|e| VmmError::Io(format!("write CONNECT handshake: {e}")))?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = (&mut reader)
        .take(MAX_VSOCK_HANDSHAKE_BYTES)
        .read_line(&mut line)
        .map_err(|e| VmmError::Io(format!("read CONNECT reply: {e}")))?;
    if n == 0 {
        return Err(VmmError::VsockProtocol("EOF during vsock handshake".into()));
    }
    if !line.ends_with('\n') {
        return Err(VmmError::VsockProtocol(
            "vsock handshake reply exceeded 256 byte limit or missing newline".into(),
        ));
    }
    let _local_port = parse_connect_response(&line)?;

    // Handshake is strictly one line; the server does not send payload before the client writes.
    Ok(reader.into_inner())
}

/// Perform a minimal HTTP/1.1 `GET <path>` over a Cloud Hypervisor `vsock` pipe.
pub fn vsock_http_get(
    socket_path: &Path,
    guest_port: u32,
    http_path: &str,
) -> Result<String, VmmError> {
    if http_path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(VmmError::InvalidConfig(format!(
            "vsock HTTP path contains forbidden whitespace/control bytes: {http_path:?}"
        )));
    }
    let path = if http_path.starts_with('/') {
        http_path.to_string()
    } else {
        format!("/{http_path}")
    };
    let mut stream = vsock_connect(socket_path, guest_port)?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| VmmError::Io(format!("write HTTP request over vsock: {e}")))?;

    let mut resp = Vec::new();
    match (&mut stream)
        .take(MAX_VSOCK_RESP_BYTES + 1)
        .read_to_end(&mut resp)
    {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset && !resp.is_empty() => {}
        Err(e) => return Err(VmmError::Io(format!("read HTTP response over vsock: {e}"))),
    }
    if resp.len() as u64 > MAX_VSOCK_RESP_BYTES {
        return Err(VmmError::VsockProtocol(format!(
            "vsock HTTP response exceeded {MAX_VSOCK_RESP_BYTES} byte limit"
        )));
    }
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[test]
    fn formats_and_parses_connect_handshake() {
        assert_eq!(format_connect_request(8080), "CONNECT 8080\n");
        assert_eq!(
            parse_connect_response("OK 1073741824\n").unwrap(),
            1_073_741_824
        );
        assert!(parse_connect_response("ERR denied\n").is_err());
        assert!(parse_connect_response("OK notanumber\n").is_err());
    }

    #[test]
    fn round_trips_http_get_over_mock_vsock_socket() {
        let dir = std::env::temp_dir().join(format!("alembic-vsock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("vsock.sock");

        let listener = UnixListener::bind(&sock).unwrap();
        let server = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(conn);
            let mut handshake = String::new();
            reader.read_line(&mut handshake).unwrap();
            assert_eq!(handshake, "CONNECT 8080\n");

            let mut conn = reader.into_inner();
            conn.write_all(b"OK 4242\n").unwrap();

            let mut reader = BufReader::new(conn);
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            assert_eq!(req_line, "GET /hello.txt HTTP/1.1\r\n");

            let mut conn = reader.into_inner();
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                .unwrap();
        });

        let body = vsock_http_get(&sock, 8080, "/hello.txt").unwrap();
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(body.contains("200 OK"));
        assert!(body.ends_with("hello"));

        // Reject CRLF HTTP request-smuggling paths.
        assert!(vsock_http_get(&sock, 8080, "/ok HTTP/1.1\r\nHost: evil\r\n").is_err());
    }

    #[test]
    fn rejects_oversized_unterminated_vsock_handshake() {
        let dir = std::env::temp_dir().join(format!(
            "alembic-vsock-handshake-cap-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("vsock.sock");

        let listener = UnixListener::bind(&sock).unwrap();
        let server = thread::spawn(move || {
            for payload in [
                vec![b'A'; 1024],
                [b"OK 4242".as_slice(), &vec![b' '; 300]].concat(),
            ] {
                let (conn, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(conn);
                let mut handshake = String::new();
                let _ = reader.read_line(&mut handshake);
                let mut conn = reader.into_inner();
                let _ = conn.write_all(&payload);
                let _ = conn.flush();
            }
        });

        for _ in 0..2 {
            let err = vsock_connect(&sock, 8080).unwrap_err();
            assert!(
                matches!(err, VmmError::VsockProtocol(_)),
                "expected VsockProtocol on >256-byte unterminated handshake, got {err:?}"
            );
        }

        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
