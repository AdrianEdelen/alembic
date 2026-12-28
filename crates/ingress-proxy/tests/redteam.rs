#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use alembic_ingress_proxy::{
    IngressConfig, IngressRoute, IngressServer, IngressServerConfig, MAX_HEADER_BYTES,
    MAX_REQ_BODY_BYTES, MAX_RESP_BYTES, normalize_host, parse_and_validate_target, rewrite_path,
    serve_tcp,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "alembic-ingress-test-{}-{}-{id}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Spawn a mock Cloud Hypervisor host vsock Unix socket speaking `CONNECT <port>\n` -> `OK 4242\n`
/// followed by HTTP/1.1. Returns `(socket_path, connection_counter)`.
fn spawn_mock_vsock<F>(
    dir: &Path,
    name: &str,
    expected_port: u32,
    handler: F,
) -> (PathBuf, Arc<AtomicUsize>)
where
    F: Fn(String, &mut UnixStream) + Send + Sync + 'static,
{
    let sock = dir.join(name);
    let listener = UnixListener::bind(&sock).expect("bind mock vsock socket");
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    let handler = Arc::new(handler);

    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            c.fetch_add(1, Ordering::SeqCst);
            let h = Arc::clone(&handler);
            thread::spawn(move || {
                let _ = conn.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = conn.set_write_timeout(Some(Duration::from_secs(3)));
                let mut reader = BufReader::new(conn);
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let expected = format!("CONNECT {expected_port}\n");
                let mut stream = reader.into_inner();
                if line != expected {
                    let _ = stream.write_all(b"ERR unexpected port\n");
                    return;
                }
                if stream.write_all(b"OK 4242\n").is_err() {
                    return;
                }
                let _ = stream.flush();

                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&chunk[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        for l in head.lines().skip(1) {
                            if let Some((k, v)) = l.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && raw.len() >= end + content_len
                    {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&raw).into_owned();
                h(req, &mut stream);
            });
        }
    });

    (sock, count)
}

fn spawn_proxy(cfg: IngressServerConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy tcp");
    let addr = listener.local_addr().expect("proxy local addr");
    let server = Arc::new(IngressServer::new(cfg));
    thread::spawn(move || {
        let _ = serve_tcp(listener, server);
    });
    addr
}

fn send_raw(addr: SocketAddr, req: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect ingress proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .expect("set write timeout");
    let _ = stream.write_all(req);
    let _ = stream.flush();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp)
}

fn echo_backend(tag: &'static str) -> impl Fn(String, &mut UnixStream) + Send + Sync + 'static {
    move |req: String, stream: &mut UnixStream| {
        let body = format!("backend={tag}\n{req}");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive, X-Backend-Hop\r\nX-Backend-Hop: secret-hop\r\nKeep-Alive: timeout=9\r\nX-Backend: {tag}\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }
}

#[test]
fn routes_strip_prefix_longest_prefix_and_segment_boundaries() {
    let tmp = TempDir::new("routing");
    let (sock_notes, c_notes) =
        spawn_mock_vsock(tmp.path(), "notes.sock", 8080, echo_backend("notes"));
    let (sock_admin, c_admin) =
        spawn_mock_vsock(tmp.path(), "admin.sock", 9090, echo_backend("admin"));
    let (sock_api, c_api) = spawn_mock_vsock(tmp.path(), "api.sock", 7070, echo_backend("api"));

    let config = IngressConfig {
        routes: vec![
            IngressRoute {
                host: "notes.local".into(),
                path_prefix: "/notes".into(),
                vsock_socket: sock_notes,
                guest_port: 8080,
                strip_prefix: true,
            },
            IngressRoute {
                host: "notes.local".into(),
                path_prefix: "/notes/admin".into(),
                vsock_socket: sock_admin,
                guest_port: 9090,
                strip_prefix: false,
            },
            IngressRoute {
                host: "api.local".into(),
                path_prefix: "/v1".into(),
                vsock_socket: sock_api,
                guest_port: 7070,
                strip_prefix: false,
            },
        ],
    };
    let proxy = spawn_proxy(IngressServerConfig::new(config));

    // 1. Declared route with Host normalization (uppercase + trailing dot + port) & strip_prefix.
    let (st, resp) = send_raw(
        proxy,
        b"GET /notes/hello.txt?v=2 HTTP/1.1\r\nHost: NOTES.LOCAL.:8443\r\nConnection: keep-alive, X-Drop-Me\r\nX-Drop-Me: leaked\r\nKeep-Alive: timeout=5\r\nX-Safe: yes\r\n\r\n",
    );
    assert_eq!(st, 200, "expected 200 OK: {resp}");
    assert!(resp.contains("backend=notes\nGET /hello.txt?v=2 HTTP/1.1\r\n"));
    assert!(resp.contains("Host: notes.local\r\n"));
    assert!(resp.contains("X-Safe: yes\r\n"));
    assert!(
        !resp.contains("X-Drop-Me"),
        "dynamic req hop header leaked: {resp}"
    );
    assert!(
        !resp.contains("X-Backend-Hop"),
        "dynamic resp hop header leaked: {resp}"
    );
    assert!(
        !resp.contains("Keep-Alive:"),
        "static hop header leaked: {resp}"
    );
    assert!(resp.contains("Connection: close\r\n"));
    assert_eq!(c_notes.load(Ordering::SeqCst), 1);

    // 2. Exact prefix match with strip_prefix -> `/` (preserving query).
    let (st, resp) = send_raw(
        proxy,
        b"GET /notes?list=1 HTTP/1.1\r\nHost: notes.local\r\n\r\n",
    );
    assert_eq!(st, 200, "exact prefix match failed: {resp}");
    assert!(resp.contains("backend=notes\nGET /?list=1 HTTP/1.1\r\n"));
    assert_eq!(c_notes.load(Ordering::SeqCst), 2);

    // 3. Longest prefix `/notes/admin` beats `/notes` and preserves path (strip_prefix = false).
    let (st, resp) = send_raw(
        proxy,
        b"GET /notes/admin/panel HTTP/1.1\r\nHost: notes.local\r\n\r\n",
    );
    assert_eq!(st, 200, "longest prefix failed: {resp}");
    assert!(resp.contains("backend=admin\nGET /notes/admin/panel HTTP/1.1\r\n"));
    assert_eq!(c_admin.load(Ordering::SeqCst), 1);
    assert_eq!(c_notes.load(Ordering::SeqCst), 2);

    // 4. POST body relayed cleanly to vsock backend.
    let (st, resp) = send_raw(
        proxy,
        b"POST /v1/items HTTP/1.1\r\nHost: api.local\r\nContent-Length: 11\r\n\r\nhello=world",
    );
    assert_eq!(st, 200, "POST failed: {resp}");
    assert!(resp.contains("backend=api\nPOST /v1/items HTTP/1.1\r\n"));
    assert!(resp.ends_with("hello=world"), "POST body missing: {resp}");
    assert_eq!(c_api.load(Ordering::SeqCst), 1);

    // 5. HEAD request relays status + headers with no body.
    let (st, resp) = send_raw(proxy, b"HEAD /v1/items HTTP/1.1\r\nHost: api.local\r\n\r\n");
    assert_eq!(st, 200, "HEAD failed: {resp}");
    assert!(
        resp.ends_with("\r\n\r\n"),
        "HEAD must not include body: {resp}"
    );

    // 6. Segment boundary: `/notes-evil` MUST NOT match `/notes` (404, 0 new vsock connects).
    let (st, resp) = send_raw(
        proxy,
        b"GET /notes-evil HTTP/1.1\r\nHost: notes.local\r\n\r\n",
    );
    assert_eq!(st, 404, "/notes-evil must not match /notes: {resp}");
    assert_eq!(c_notes.load(Ordering::SeqCst), 2);
    assert_eq!(c_admin.load(Ordering::SeqCst), 1);
    assert_eq!(c_api.load(Ordering::SeqCst), 2);
}

#[test]
fn undeclared_host_path_and_traversal_never_touch_vsock() {
    let tmp = TempDir::new("default-deny");
    let (sock, connects) = spawn_mock_vsock(tmp.path(), "notes.sock", 8080, echo_backend("notes"));

    let config = IngressConfig {
        routes: vec![IngressRoute {
            host: "notes.local".into(),
            path_prefix: "/notes".into(),
            vsock_socket: sock,
            guest_port: 8080,
            strip_prefix: true,
        }],
    };
    let proxy = spawn_proxy(IngressServerConfig::new(config));

    // Undeclared host & undeclared path -> 404 Not Found.
    let not_found_cases = [
        (
            "undeclared host",
            "GET /notes HTTP/1.1\r\nHost: evil.local\r\n\r\n",
        ),
        (
            "undeclared path",
            "GET /secret HTTP/1.1\r\nHost: notes.local\r\n\r\n",
        ),
        (
            "segment prefix confusion",
            "GET /notes-secret/a HTTP/1.1\r\nHost: notes.local\r\n\r\n",
        ),
        (
            "root not declared",
            "GET / HTTP/1.1\r\nHost: notes.local\r\n\r\n",
        ),
    ];
    for (name, req) in not_found_cases {
        let (st, resp) = send_raw(proxy, req.as_bytes());
        assert_eq!(st, 404, "case '{name}' must return 404, got: {resp}");
    }

    // Traversal & malformed path attacks -> 400 Bad Request BEFORE routing.
    let traversal_paths = [
        "/notes/../secret",
        "/notes/%2e%2e/secret",
        "/notes/%2E%2E/secret",
        "/notes/%2f..",
        "/notes/%2Fsecret",
        "/notes/%5csecret",
        "/notes/%5Csecret",
        "/notes/./secret",
        "/notes//secret",
        "//evil.local/notes",
        "/notes\\secret",
        "/notes/%00secret",
        "/notes/%0d%0aInjected",
        "/notes/%2",
        "http://notes.local/notes",
    ];
    for target in traversal_paths {
        let req = format!("GET {target} HTTP/1.1\r\nHost: notes.local\r\n\r\n");
        let (st, resp) = send_raw(proxy, req.as_bytes());
        assert_eq!(
            st, 400,
            "traversal/malformed path '{target}' must return 400, got: {resp}"
        );
    }

    assert_eq!(
        connects.load(Ordering::SeqCst),
        0,
        "vsock backend must NEVER be contacted on 400/404 requests"
    );

    // Empty config is strictly default-deny.
    let empty_proxy = spawn_proxy(IngressServerConfig::new(IngressConfig { routes: vec![] }));
    let (st, _) = send_raw(
        empty_proxy,
        b"GET /notes HTTP/1.1\r\nHost: notes.local\r\n\r\n",
    );
    assert_eq!(st, 404);
}

#[test]
fn http_smuggling_and_abuse_attacks_are_rejected_without_touching_vsock() {
    let tmp = TempDir::new("smuggling");
    let (sock, connects) = spawn_mock_vsock(tmp.path(), "notes.sock", 8080, echo_backend("notes"));

    let config = IngressConfig {
        routes: vec![IngressRoute {
            host: "notes.local".into(),
            path_prefix: "/".into(),
            vsock_socket: sock,
            guest_port: 8080,
            strip_prefix: false,
        }],
    };
    let proxy = spawn_proxy(IngressServerConfig::new(config));

    let attacks: &[(&str, u16, Vec<u8>)] = &[
        (
            "CL + TE conflict",
            400,
            b"POST /notes HTTP/1.1\r\nHost: notes.local\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec(),
        ),
        (
            "Transfer-Encoding alone",
            400,
            b"POST /notes HTTP/1.1\r\nHost: notes.local\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec(),
        ),
        (
            "duplicate Content-Length",
            400,
            b"POST /notes HTTP/1.1\r\nHost: notes.local\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
        ),
        (
            "non-numeric Content-Length",
            400,
            b"POST /notes HTTP/1.1\r\nHost: notes.local\r\nContent-Length: +5\r\n\r\nhello".to_vec(),
        ),
        (
            "missing Host header",
            400,
            b"GET /notes HTTP/1.1\r\n\r\n".to_vec(),
        ),
        (
            "double Host header",
            400,
            b"GET /notes HTTP/1.1\r\nHost: notes.local\r\nHost: other.local\r\n\r\n".to_vec(),
        ),
        (
            "invalid Host port zero",
            400,
            b"GET /notes HTTP/1.1\r\nHost: notes.local:0\r\n\r\n".to_vec(),
        ),
        (
            "obs-fold continuation header",
            400,
            b"GET /notes HTTP/1.1\r\nHost: notes.local\r\nX-Foo: a\r\n b\r\n\r\n".to_vec(),
        ),
        (
            "bare LF header injection",
            400,
            b"GET /notes HTTP/1.1\r\nHost: notes.local\nX-Evil: 1\r\n\r\n".to_vec(),
        ),
        (
            "whitespace before header colon",
            400,
            b"GET /notes HTTP/1.1\r\nHost: notes.local\r\nContent-Length : 0\r\n\r\n".to_vec(),
        ),
        (
            "NUL byte in header",
            400,
            b"GET /notes HTTP/1.1\r\nHost: notes.local\r\nX-Bad: a\x00b\r\n\r\n".to_vec(),
        ),
        (
            "HTTP/1.0 rejected",
            400,
            b"GET /notes HTTP/1.0\r\nHost: notes.local\r\n\r\n".to_vec(),
        ),
        (
            "CONNECT method forbidden",
            405,
            b"CONNECT notes.local:443 HTTP/1.1\r\nHost: notes.local:443\r\n\r\n".to_vec(),
        ),
        (
            "TRACE method forbidden",
            405,
            b"TRACE /notes HTTP/1.1\r\nHost: notes.local\r\n\r\n".to_vec(),
        ),
        (
            "headers > 16 KiB",
            431,
            format!(
                "GET /notes HTTP/1.1\r\nHost: notes.local\r\nX-Pad: {}\r\n\r\n",
                "A".repeat(MAX_HEADER_BYTES + 1024)
            )
            .into_bytes(),
        ),
        (
            "Content-Length > 16 MiB",
            413,
            format!(
                "POST /notes HTTP/1.1\r\nHost: notes.local\r\nContent-Length: {}\r\n\r\n",
                MAX_REQ_BODY_BYTES + 1
            )
            .into_bytes(),
        ),
    ];

    for (name, expected, payload) in attacks {
        let (st, resp) = send_raw(proxy, payload);
        assert_eq!(
            st, *expected,
            "smuggling/abuse case '{name}' expected {expected}, got {st}: {resp}"
        );
    }

    assert_eq!(
        connects.load(Ordering::SeqCst),
        0,
        "vsock backend must NEVER be contacted on rejected HTTP attacks"
    );
}

#[test]
fn oversized_backend_response_and_strict_config_and_concurrency_cap() {
    let tmp = TempDir::new("limits");

    // 1. Backend advertising Content-Length > 16 MiB is rejected with 502.
    let (sock_huge, _) = spawn_mock_vsock(tmp.path(), "huge.sock", 8081, |_req, stream| {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_RESP_BYTES + 1
        );
        let _ = stream.write_all(resp.as_bytes());
    });
    let proxy = spawn_proxy(IngressServerConfig::new(IngressConfig {
        routes: vec![IngressRoute {
            host: "huge.local".into(),
            path_prefix: "/".into(),
            vsock_socket: sock_huge,
            guest_port: 8081,
            strip_prefix: false,
        }],
    }));
    let (st, resp) = send_raw(proxy, b"GET /big HTTP/1.1\r\nHost: huge.local\r\n\r\n");
    assert_eq!(st, 502, "oversized backend response must be 502: {resp}");

    // 2. Unreachable vsock socket -> 502 Bad Gateway.
    let missing_proxy = spawn_proxy(IngressServerConfig::new(IngressConfig {
        routes: vec![IngressRoute {
            host: "down.local".into(),
            path_prefix: "/".into(),
            vsock_socket: tmp.path().join("nonexistent.sock"),
            guest_port: 8080,
            strip_prefix: false,
        }],
    }));
    let (st, _) = send_raw(missing_proxy, b"GET / HTTP/1.1\r\nHost: down.local\r\n\r\n");
    assert_eq!(st, 502);

    // 3. Strict serde(deny_unknown_fields) rejects unknown fields.
    let bad_cfg = r#"{"routes": [], "extra": true}"#;
    assert!(serde_json::from_str::<IngressConfig>(bad_cfg).is_err());
    let bad_route = r#"{"routes": [{"host":"a","path_prefix":"/","vsock_socket":"/tmp/s","guest_port":80,"bogus":1}]}"#;
    assert!(serde_json::from_str::<IngressConfig>(bad_route).is_err());

    // 4. Concurrency cap drops excess connection while slot is held, then recovers after Drop.
    let (sock_ok, _) = spawn_mock_vsock(tmp.path(), "ok.sock", 8082, echo_backend("ok"));
    let cap_proxy = spawn_proxy(IngressServerConfig {
        config: IngressConfig {
            routes: vec![IngressRoute {
                host: "ok.local".into(),
                path_prefix: "/".into(),
                vsock_socket: sock_ok,
                guest_port: 8082,
                strip_prefix: false,
            }],
        },
        io_timeout: Duration::from_millis(500),
        max_concurrent: 1,
    });
    // Hold the single slot open with an idle TCP connection.
    let holder = TcpStream::connect(cap_proxy).expect("open slot holder");
    thread::sleep(Duration::from_millis(40));
    let (st_dropped, _) = send_raw(cap_proxy, b"GET /a HTTP/1.1\r\nHost: ok.local\r\n\r\n");
    assert_eq!(
        st_dropped, 0,
        "excess connection should be closed immediately when at cap"
    );
    drop(holder);
    thread::sleep(Duration::from_millis(60));
    let (st_ok, _) = send_raw(cap_proxy, b"GET /a HTTP/1.1\r\nHost: ok.local\r\n\r\n");
    assert_eq!(
        st_ok, 200,
        "slot must be released via RAII guard after disconnect"
    );
}

#[test]
fn unit_helpers_normalize_validate_and_rewrite_cleanly() {
    assert_eq!(
        normalize_host("Notes.Example.COM.:8443").as_deref(),
        Some("notes.example.com")
    );
    assert_eq!(normalize_host("[::1]:8080").as_deref(), Some("[::1]"));
    assert_eq!(normalize_host("notes.local.."), None);
    assert_eq!(normalize_host("notes.local:0"), None);
    assert_eq!(normalize_host("user@notes.local"), None);

    assert_eq!(
        parse_and_validate_target("/notes/a%20b?k=1#frag"),
        Some(("/notes/a%20b", Some("k=1")))
    );
    assert_eq!(parse_and_validate_target("/notes/%2e%2e/x"), None);
    assert_eq!(parse_and_validate_target("/notes/%2f/x"), None);
    assert_eq!(parse_and_validate_target("/notes/%5C/x"), None);
    assert_eq!(parse_and_validate_target("/notes//x"), None);

    let route = IngressRoute {
        host: "notes.local".into(),
        path_prefix: "/notes".into(),
        vsock_socket: PathBuf::from("/tmp/v.sock"),
        guest_port: 8080,
        strip_prefix: true,
    };
    assert_eq!(rewrite_path("/notes", None, &route), "/");
    assert_eq!(rewrite_path("/notes/", None, &route), "/");
    assert_eq!(rewrite_path("/notes/doc", Some("a=1"), &route), "/doc?a=1");
}

#[test]
fn cl0_connection_header_preserves_content_length_and_backend_te_returns_502() {
    let tmp = TempDir::new("cl0-and-te");
    let (sock_echo, _) = spawn_mock_vsock(tmp.path(), "echo.sock", 8080, echo_backend("echo"));
    let (sock_te, _) = spawn_mock_vsock(tmp.path(), "te.sock", 8081, |_req, stream| {
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        );
    });

    // Backend that accepts vsock handshake then immediately closes before reading request body.
    let sock_drop = tmp.path().join("drop.sock");
    let drop_listener = UnixListener::bind(&sock_drop).expect("bind drop vsock");
    thread::spawn(move || {
        for conn in drop_listener.incoming().flatten() {
            thread::spawn(move || {
                let mut reader = BufReader::new(conn);
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let mut stream = reader.into_inner();
                let _ = stream.write_all(b"OK 4242\n");
                let _ = stream.flush();
                // Immediately drop stream so proxy hits upstream write error during body relay.
                drop(stream);
            });
        }
    });

    let proxy = spawn_proxy(IngressServerConfig::new(IngressConfig {
        routes: vec![
            IngressRoute {
                host: "echo.local".into(),
                path_prefix: "/".into(),
                vsock_socket: sock_echo,
                guest_port: 8080,
                strip_prefix: false,
            },
            IngressRoute {
                host: "te.local".into(),
                path_prefix: "/".into(),
                vsock_socket: sock_te,
                guest_port: 8081,
                strip_prefix: false,
            },
            IngressRoute {
                host: "drop.local".into(),
                path_prefix: "/".into(),
                vsock_socket: sock_drop,
                guest_port: 8082,
                strip_prefix: false,
            },
        ],
    }));

    // 1. CL.0 smuggling attempt: Connection: content-length must NOT strip Content-Length or Host.
    let (st, resp) = send_raw(
        proxy,
        b"POST /cl0 HTTP/1.1\r\nHost: echo.local\r\nConnection: content-length, host, X-Drop\r\nX-Drop: secret\r\nContent-Length: 12\r\n\r\nalembic-body",
    );
    assert_eq!(st, 200, "CL.0 regression request failed: {resp}");
    assert!(
        resp.contains("Content-Length: 12\r\n"),
        "Content-Length was stripped via Connection header (CL.0 smuggling!): {resp}"
    );
    assert!(
        resp.contains("Host: echo.local\r\n"),
        "Host was stripped via Connection header: {resp}"
    );
    assert!(
        !resp.contains("X-Drop"),
        "non-framing hop-by-hop header should still be stripped: {resp}"
    );
    assert!(resp.ends_with("alembic-body"), "body missing: {resp}");

    // 2. Backend response with Transfer-Encoding must be rejected with 502.
    let (st, resp) = send_raw(proxy, b"GET /chunked HTTP/1.1\r\nHost: te.local\r\n\r\n");
    assert_eq!(
        st, 502,
        "backend Transfer-Encoding response must be rejected with 502, got {st}: {resp}"
    );

    // 3. Upstream write error during request body relay must map to 502 (not 400).
    let body = vec![b'X'; 512 * 1024];
    let mut big_req = format!(
        "POST /upload HTTP/1.1\r\nHost: drop.local\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    big_req.extend_from_slice(&body);
    let (st, resp) = send_raw(proxy, &big_req);
    assert_eq!(
        st, 502,
        "upstream write error during body relay must return 502 (not 400), got {st}: {resp}"
    );
}
