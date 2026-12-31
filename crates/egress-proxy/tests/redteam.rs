#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use alembic_egress_proxy::{
    AllowedTarget, DnsResolver, EgressPolicy, MAX_RESP_BYTES, ProxyConfig, ProxyServer,
    is_public_routable_ip, normalize_domain_host, serve_tcp, serve_unix, serve_unix_listener_until,
};

fn spawn_proxy(config: ProxyConfig, resolver: Arc<dyn DnsResolver>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy listener");
    let addr = listener.local_addr().expect("proxy local addr");
    let server = Arc::new(ProxyServer::new(config, resolver));
    thread::spawn(move || {
        let _ = serve_tcp(listener, server);
    });
    addr
}

fn spawn_mock_upstream<F>(handler: F) -> u16
where
    F: Fn(String, &mut TcpStream) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let port = listener.local_addr().expect("upstream addr").port();
    let handler = Arc::new(handler);
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let h = Arc::clone(&handler);
            thread::spawn(move || {
                let mut stream = conn;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut data = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let n = stream.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&data[..pos]);
                        let content_len = headers
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if data.len() >= pos + 4 + content_len {
                            break;
                        }
                    }
                }
                let req = String::from_utf8_lossy(&data).into_owned();
                h(req, &mut stream);
            });
        }
    });
    port
}

fn send_raw(addr: SocketAddr, req: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set timeout");
    stream.write_all(req).expect("write request");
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

fn counting_resolver(ips: Vec<IpAddr>) -> (Arc<AtomicUsize>, Arc<dyn DnsResolver>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&calls);
    let resolver: Arc<dyn DnsResolver> = Arc::new(move |_host: &str, _port: u16| {
        c.fetch_add(1, Ordering::SeqCst);
        Ok(ips.clone())
    });
    (calls, resolver)
}

fn base_policy(port: u16) -> EgressPolicy {
    EgressPolicy {
        policy_id: "test-policy".into(),
        allowed_targets: vec![AllowedTarget {
            host: "allowed.example".into(),
            port,
            allow_connect: false,
            force_tls: false,
            auth_header: None,
        }],
    }
}

#[test]
fn disallowed_domain_and_empty_policy_return_403_without_dns_lookup() {
    let (calls, resolver) = counting_resolver(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    let proxy = spawn_proxy(ProxyConfig::new(base_policy(80)), resolver);

    let (status, resp) = send_raw(
        proxy,
        b"GET http://evil.example/secret HTTP/1.1\r\nHost: evil.example\r\n\r\n",
    );
    assert_eq!(status, 403, "disallowed domain must be 403: {resp}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "DNS must NEVER be resolved for disallowed hosts (kills DNS covert channels)"
    );

    // Empty allowlist denies everything fail-closed.
    let empty_policy = EgressPolicy {
        policy_id: "deny-all".into(),
        allowed_targets: vec![],
    };
    let (calls2, resolver2) = counting_resolver(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    let empty_proxy = spawn_proxy(ProxyConfig::new(empty_policy), resolver2);
    let (status2, _) = send_raw(
        empty_proxy,
        b"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
    );
    assert_eq!(status2, 403);
    assert_eq!(calls2.load(Ordering::SeqCst), 0);
}

#[test]
fn raw_ip_literals_and_obfuscated_ips_are_rejected_403() {
    // Even if a misconfigured policy tried to allow raw IPs, normalize_domain_host rejects them.
    let policy = EgressPolicy {
        policy_id: "raw-ip-test".into(),
        allowed_targets: vec![
            AllowedTarget {
                host: "127.0.0.1".into(),
                port: 80,
                allow_connect: true,
                force_tls: false,
                auth_header: None,
            },
            AllowedTarget {
                host: "169.254.169.254".into(),
                port: 80,
                allow_connect: true,
                force_tls: false,
                auth_header: None,
            },
            AllowedTarget {
                host: "[::1]".into(),
                port: 80,
                allow_connect: true,
                force_tls: false,
                auth_header: None,
            },
        ],
    };
    let (calls, resolver) = counting_resolver(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    let proxy = spawn_proxy(ProxyConfig::new(policy), resolver);

    let ip_hosts = [
        "127.0.0.1",
        "169.254.169.254",
        "[::1]",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "127.1",
        "0x7f.0.0.1",
        "127.0.0.1.",
    ];

    for host in ip_hosts {
        let abs_req =
            format!("GET http://{host}/latest/meta-data/ HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let (status, resp) = send_raw(proxy, abs_req.as_bytes());
        assert_eq!(
            status, 403,
            "raw IP literal (absolute) '{host}' must return 403, got {resp}"
        );

        let orig_req = format!("GET /latest/meta-data/ HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let (status2, resp2) = send_raw(proxy, orig_req.as_bytes());
        assert_eq!(
            status2, 403,
            "raw IP literal (origin-form) '{host}' must return 403, got {resp2}"
        );
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "DNS resolver must never be invoked for raw IP literals"
    );
}

#[test]
fn dns_rebinding_to_private_or_metadata_ips_is_blocked_403() {
    let rebind_targets: Vec<IpAddr> = vec![
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("::ffff:169.254.169.254".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("fc00::1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("::1".parse::<Ipv6Addr>().unwrap()),
    ];

    for ip in rebind_targets {
        // NEVER enable allow_private_ips_for_test on SSRF/rebinding tests!
        let cfg = ProxyConfig::new(base_policy(80));
        assert!(!cfg.allow_private_ips_for_test);
        let (_, resolver) = counting_resolver(vec![ip]);
        let proxy = spawn_proxy(cfg, resolver);

        let (status, resp) = send_raw(
            proxy,
            b"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
        );
        assert_eq!(
            status, 403,
            "DNS rebinding to {ip} must be blocked with 403, got: {resp}"
        );
    }

    // Mixed record [public, loopback] must STILL fail closed with 403.
    let cfg = ProxyConfig::new(base_policy(80));
    let (_, resolver) = counting_resolver(vec![
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
    ]);
    let proxy = spawn_proxy(cfg, resolver);
    let (status, resp) = send_raw(
        proxy,
        b"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
    );
    assert_eq!(
        status, 403,
        "mixed public+private DNS must fail closed: {resp}"
    );
}

#[test]
fn redirect_bypass_to_disallowed_host_or_ip_is_blocked_403() {
    let upstream_port = spawn_mock_upstream(|req, stream| {
        let location = if req.starts_with("GET /to-evil ") {
            "http://evil.example/exfil"
        } else if req.starts_with("GET /to-metadata ") {
            "http://169.254.169.254/latest/meta-data/"
        } else if req.starts_with("GET /to-ipv6 ") {
            "http://[::1]/"
        } else if req.starts_with("GET /to-scheme-rel ") {
            "//evil.example/exfil"
        } else if req.starts_with("GET /to-file ") {
            "file:///etc/passwd"
        } else if req.starts_with("GET /to-same-origin ") {
            "/safe-relative-path"
        } else {
            "http://evil.example/"
        };
        let resp =
            format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 4\r\n\r\nmove");
        let _ = stream.write_all(resp.as_bytes());
    });

    // Test-only loopback flag ONLY so the proxy can reach our local mock origin.
    let mut cfg = ProxyConfig::new(base_policy(upstream_port));
    cfg.allow_private_ips_for_test = true;
    let (_, resolver) = counting_resolver(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let proxy = spawn_proxy(cfg, resolver);

    for path in [
        "/to-evil",
        "/to-metadata",
        "/to-ipv6",
        "/to-scheme-rel",
        "/to-file",
    ] {
        let req = format!(
            "GET http://allowed.example:{upstream_port}{path} HTTP/1.1\r\nHost: allowed.example:{upstream_port}\r\n\r\n"
        );
        let (status, resp) = send_raw(proxy, req.as_bytes());
        assert_eq!(
            status, 403,
            "redirect {path} must be stripped and blocked with 403, got: {resp}"
        );
        assert!(
            resp.contains("redirect to disallowed host blocked"),
            "expected explicit redirect block body, got: {resp}"
        );
        assert!(
            !resp.contains("Location:"),
            "blocked redirect must never leak upstream Location header: {resp}"
        );
    }

    // Same-origin relative redirect is returned as 302 (never auto-followed by proxy).
    let req = format!(
        "GET http://allowed.example:{upstream_port}/to-same-origin HTTP/1.1\r\nHost: allowed.example:{upstream_port}\r\n\r\n"
    );
    let (status, resp) = send_raw(proxy, req.as_bytes());
    assert_eq!(
        status, 302,
        "same-origin relative redirect should pass as 302: {resp}"
    );
    assert!(resp.contains("Location: /safe-relative-path"));
}

#[test]
fn http_smuggling_and_parser_attacks_are_rejected() {
    let (_, resolver) = counting_resolver(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    let proxy = spawn_proxy(ProxyConfig::new(base_policy(80)), resolver);

    let attacks: &[(&str, Vec<u8>)] = &[
        (
            "CL + TE conflict",
            b"POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec(),
        ),
        (
            "duplicate Content-Length",
            b"POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
        ),
        (
            "mismatched Host header",
            b"GET http://allowed.example/ HTTP/1.1\r\nHost: evil.example\r\n\r\n".to_vec(),
        ),
        (
            "missing Host header",
            b"GET http://allowed.example/ HTTP/1.1\r\n\r\n".to_vec(),
        ),
        (
            "multiple Host headers",
            b"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nHost: evil.example\r\n\r\n".to_vec(),
        ),
        (
            "obs-fold continuation header",
            b"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nX-Test: a\r\n b\r\n\r\n".to_vec(),
        ),
        (
            "bare LF header injection",
            b"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\nX-Evil: 1\r\n\r\n".to_vec(),
        ),
        (
            "whitespace before header colon",
            b"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nContent-Length : 0\r\n\r\n".to_vec(),
        ),
        (
            "userinfo authority confusion",
            b"GET http://allowed.example@evil.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n".to_vec(),
        ),
        (
            "oversized headers > 16 KiB",
            format!(
                "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nX-Pad: {}\r\n\r\n",
                "A".repeat(17 * 1024)
            )
            .into_bytes(),
        ),
    ];

    for (name, payload) in attacks {
        let (status, resp) = send_raw(proxy, payload);
        if *name == "oversized headers > 16 KiB" {
            assert_eq!(
                status, 431,
                "smuggling attack '{name}' must return 431, got {status}: {resp}"
            );
        } else {
            assert!(
                status == 400 || status == 403,
                "smuggling attack '{name}' must return 400 or 403, got {status}: {resp}"
            );
        }
    }
}

#[test]
fn connect_bypass_attacks_are_blocked_403() {
    let policy = EgressPolicy {
        policy_id: "connect-policy".into(),
        allowed_targets: vec![
            AllowedTarget {
                host: "allowed.example".into(),
                port: 443,
                allow_connect: true,
                force_tls: false,
                auth_header: None,
            },
            AllowedTarget {
                host: "no-connect.example".into(),
                port: 443,
                allow_connect: false,
                force_tls: false,
                auth_header: None,
            },
        ],
    };
    let (calls, resolver) = counting_resolver(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    let proxy = spawn_proxy(ProxyConfig::new(policy.clone()), resolver);

    let connect_attacks = [
        (
            "disallowed domain",
            "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
        ),
        (
            "raw IPv4 literal",
            "CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\n\r\n",
        ),
        (
            "raw IPv6 literal",
            "CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n",
        ),
        (
            "disallowed port on allowed host",
            "CONNECT allowed.example:22 HTTP/1.1\r\nHost: allowed.example:22\r\n\r\n",
        ),
        (
            "allow_connect=false target",
            "CONNECT no-connect.example:443 HTTP/1.1\r\nHost: no-connect.example:443\r\n\r\n",
        ),
    ];

    for (name, req) in connect_attacks {
        let (status, resp) = send_raw(proxy, req.as_bytes());
        assert_eq!(
            status, 403,
            "CONNECT bypass '{name}' must return 403, got: {resp}"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // CONNECT DNS rebinding to loopback must also be 403 (with allow_private_ips_for_test=false).
    let (_, rebind_resolver) = counting_resolver(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let rebind_proxy = spawn_proxy(ProxyConfig::new(policy), rebind_resolver);
    let (status, resp) = send_raw(
        rebind_proxy,
        b"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n",
    );
    assert_eq!(status, 403, "CONNECT DNS rebinding must be 403: {resp}");
}

#[test]
fn positive_happy_path_http_connect_and_unix_socket() {
    // 1. Mock HTTP origin
    let upstream_port = spawn_mock_upstream(|req, stream| {
        let body = if req.starts_with("POST /echo ") {
            req.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
        } else {
            format!("ok:{}", req.lines().next().unwrap_or(""))
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
    });

    // 2. Mock CONNECT echo tunnel target
    let tunnel_listener = TcpListener::bind("127.0.0.1:0").expect("bind tunnel target");
    let tunnel_port = tunnel_listener.local_addr().unwrap().port();
    thread::spawn(move || {
        if let Ok((mut s, _)) = tunnel_listener.accept() {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf) {
                let _ = s.write_all(b"pong:");
                let _ = s.write_all(&buf[..n]);
            }
        }
    });

    let policy = EgressPolicy {
        policy_id: "happy-path".into(),
        allowed_targets: vec![
            AllowedTarget {
                host: "allowed.example".into(),
                port: upstream_port,
                allow_connect: false,
                force_tls: false,
                auth_header: None,
            },
            AllowedTarget {
                host: "tunnel.example".into(),
                port: tunnel_port,
                allow_connect: true,
                force_tls: false,
                auth_header: None,
            },
        ],
    };

    // Test-only flag ONLY on the positive local mock test!
    let mut cfg = ProxyConfig::new(policy);
    cfg.allow_private_ips_for_test = true;
    let (_, resolver) = counting_resolver(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let proxy = spawn_proxy(cfg.clone(), Arc::clone(&resolver));

    // Case-insensitive + trailing-dot absolute-form GET
    let get_req = format!(
        "GET http://ALLOWED.EXAMPLE.:{upstream_port}/hello HTTP/1.1\r\nHost: allowed.example:{upstream_port}\r\n\r\n"
    );
    let (status, resp) = send_raw(proxy, get_req.as_bytes());
    assert_eq!(status, 200, "happy-path GET failed: {resp}");
    assert!(
        resp.ends_with("ok:GET /hello HTTP/1.1"),
        "unexpected body: {resp}"
    );

    // Origin-form POST with Content-Length
    let post_req = format!(
        "POST /echo HTTP/1.1\r\nHost: allowed.example:{upstream_port}\r\nContent-Length: 12\r\n\r\nalembic-data"
    );
    let (status, resp) = send_raw(proxy, post_req.as_bytes());
    assert_eq!(status, 200, "happy-path POST failed: {resp}");
    assert!(
        resp.ends_with("alembic-data"),
        "unexpected POST body: {resp}"
    );

    // Policy-gated CONNECT tunnel
    let mut conn = TcpStream::connect(proxy).expect("connect for CONNECT");
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let connect_req = format!(
        "CONNECT tunnel.example:{tunnel_port} HTTP/1.1\r\nHost: tunnel.example:{tunnel_port}\r\n\r\n"
    );
    conn.write_all(connect_req.as_bytes()).unwrap();
    let mut head = [0u8; 64];
    let n = conn.read(&mut head).unwrap();
    assert!(
        std::str::from_utf8(&head[..n])
            .unwrap()
            .starts_with("HTTP/1.1 200 Connection Established"),
        "expected 200 Connection Established"
    );
    conn.write_all(b"ping").unwrap();
    let mut reply = String::new();
    let _ = conn.read_to_string(&mut reply);
    assert_eq!(reply, "pong:ping");

    // Unix socket listener (vsock-ready path)
    let sock_path =
        std::env::temp_dir().join(format!("alembic-egress-test-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock_path);
    let srv = Arc::new(ProxyServer::new(cfg, resolver));
    let sock_clone = sock_path.clone();
    thread::spawn(move || {
        let _ = serve_unix(&sock_clone, srv);
    });
    // Brief wait for UnixListener::bind
    let mut ustream = loop {
        match UnixStream::connect(&sock_path) {
            Ok(s) => break s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("failed connecting unix socket: {e}"),
        }
    };
    ustream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let unix_req =
        format!("GET /via-unix HTTP/1.1\r\nHost: allowed.example:{upstream_port}\r\n\r\n");
    ustream.write_all(unix_req.as_bytes()).unwrap();
    let mut unix_resp = String::new();
    let _ = ustream.read_to_string(&mut unix_resp);
    let _ = std::fs::remove_file(&sock_path);
    assert!(
        unix_resp.starts_with("HTTP/1.1 200 OK")
            && unix_resp.ends_with("ok:GET /via-unix HTTP/1.1"),
        "unix socket request failed: {unix_resp}"
    );
}

#[test]
fn unit_ip_classifier_and_host_normalizer() {
    assert_eq!(
        normalize_domain_host("API.GitHub.COM."),
        Some("api.github.com".into())
    );
    for bad in [
        "",
        ".",
        "example.com..",
        "-bad.example",
        "bad-.example",
        "127.0.0.1",
        "0177.0.0.1",
        "2130706433",
        "0x7f000001",
        "[::1]",
        "::1",
        "foo.123",
    ] {
        assert_eq!(normalize_domain_host(bad), None, "must reject '{bad}'");
    }

    assert!(is_public_routable_ip("93.184.216.34".parse().unwrap()));
    assert!(is_public_routable_ip("1.1.1.1".parse().unwrap()));
    assert!(is_public_routable_ip(
        "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
    ));

    for non_public in [
        "0.0.0.0",
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd00::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "2001:db8::1",
        "2001:0000::1",
        "2001:0002::1",
        "2002:7f00:0001::1",
    ] {
        assert!(
            !is_public_routable_ip(non_public.parse().unwrap()),
            "must reject non-public IP {non_public}"
        );
    }
}

#[test]
fn cli_usage_and_invalid_policy_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_alembic-egress-proxy");
    let help = std::process::Command::new(bin)
        .arg("--help")
        .output()
        .expect("run --help");
    assert!(help.status.success());

    let bad = std::process::Command::new(bin)
        .args([
            "--policy",
            "/nonexistent/policy.json",
            "--listen",
            "127.0.0.1:0",
        ])
        .output()
        .expect("run invalid policy");
    assert!(!bad.status.success());
}

#[test]
fn cl0_connection_header_preserves_content_length_and_response_parity() {
    let upstream_port = spawn_mock_upstream(|req, stream| {
        if req.starts_with("POST /cl0 ") {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req}",
                req.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        } else if req.starts_with("GET /info ") {
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        } else if req.starts_with("GET /conflict ") {
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            );
        } else if req.starts_with("GET /huge ") {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                MAX_RESP_BYTES + 1
            );
            let _ = stream.write_all(resp.as_bytes());
        } else if req.starts_with("GET /empty204 ") {
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\nignored");
        } else if req.starts_with("GET /notmod304 ") {
            let _ = stream.write_all(b"HTTP/1.1 304 Not Modified\r\n\r\nignored");
        }
    });

    let mut cfg = ProxyConfig::new(base_policy(upstream_port));
    cfg.allow_private_ips_for_test = true;
    let (_, resolver) = counting_resolver(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let proxy = spawn_proxy(cfg.clone(), Arc::clone(&resolver));

    // CL.0 smuggling attempt: Connection: content-length must NOT strip Content-Length or Host.
    let cl0_req = format!(
        "POST http://allowed.example:{upstream_port}/cl0 HTTP/1.1\r\nHost: allowed.example:{upstream_port}\r\nConnection: content-length, host, X-Drop\r\nX-Drop: secret\r\nContent-Length: 12\r\n\r\nalembic-body"
    );
    let (st, resp) = send_raw(proxy, cl0_req.as_bytes());
    assert_eq!(st, 200, "CL.0 regression request failed: {resp}");
    assert!(
        resp.contains("Content-Length: 12\r\n"),
        "Content-Length was stripped via Connection header (CL.0 smuggling!): {resp}"
    );
    assert!(
        resp.contains(&format!("Host: allowed.example:{upstream_port}\r\n")),
        "Host was stripped via Connection header: {resp}"
    );
    assert!(
        !resp.contains("X-Drop"),
        "non-framing hop-by-hop header should still be stripped: {resp}"
    );
    assert!(resp.ends_with("alembic-body"), "body missing: {resp}");

    // Upstream response parity checks: <200, CL+TE conflict, >MAX_RESP_BYTES -> 502.
    for (label, path) in [
        ("1xx status", "/info"),
        ("CL+TE conflict", "/conflict"),
        ("oversized Content-Length", "/huge"),
    ] {
        let req = format!(
            "GET http://allowed.example:{upstream_port}{path} HTTP/1.1\r\nHost: allowed.example:{upstream_port}\r\n\r\n"
        );
        let (st, resp) = send_raw(proxy, req.as_bytes());
        assert_eq!(
            st, 502,
            "upstream {label} must return 502, got {st}: {resp}"
        );
    }

    // 204 / 304 must skip body relay cleanly.
    for (path, expected) in [("/empty204", 204u16), ("/notmod304", 304u16)] {
        let req = format!(
            "GET http://allowed.example:{upstream_port}{path} HTTP/1.1\r\nHost: allowed.example:{upstream_port}\r\n\r\n"
        );
        let (st, resp) = send_raw(proxy, req.as_bytes());
        assert_eq!(st, expected, "expected {expected} for {path}, got: {resp}");
        assert!(
            resp.ends_with("\r\n\r\n"),
            "{expected} must not relay body bytes: {resp}"
        );
    }

    // Verify serve_unix_listener_until exits promptly on shutdown signal.
    let sock_path = std::env::temp_dir().join(format!(
        "alembic-egress-shutdown-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).expect("bind unix listener");
    let shutdown = Arc::new(AtomicBool::new(false));
    let srv = Arc::new(ProxyServer::new(cfg, resolver));
    let flag = Arc::clone(&shutdown);
    let handle = thread::spawn(move || {
        let _ = serve_unix_listener_until(listener, srv, flag);
    });
    shutdown.store(true, Ordering::Release);
    handle.join().expect("listener thread must exit cleanly");
    let _ = std::fs::remove_file(&sock_path);
}

fn spawn_mock_tls_upstream(san_host: &str) -> (u16, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec![san_host.to_owned()])
        .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem().into_bytes();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    #[expect(
        deprecated,
        reason = "ring provider intentionally used for compact offline Nix builds"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("safe default protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der.into())
            .expect("build rustls ServerConfig"),
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tls upstream");
    let port = listener.local_addr().expect("tls upstream addr").port();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let cfg = Arc::clone(&server_cfg);
            thread::spawn(move || {
                let _ = conn.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = conn.set_write_timeout(Some(Duration::from_secs(3)));
                let Ok(server_conn) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut stream = rustls::StreamOwned::new(server_conn, conn);
                let mut buf = [0u8; 4096];
                let mut data = Vec::new();
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n]);
                    if data.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let body = "tls-ok";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        }
    });
    (port, cert_pem)
}

#[test]
fn https_egress_verifies_ca_and_hostname_and_supports_connect_tunnel() {
    let (tls_port, ca_pem) = spawn_mock_tls_upstream("api.allowed.example");
    let (_calls, resolver) = counting_resolver(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let policy = EgressPolicy {
        policy_id: "tls-policy".into(),
        allowed_targets: vec![AllowedTarget {
            host: "api.allowed.example".into(),
            port: tls_port,
            allow_connect: true,
            force_tls: false,
            auth_header: None,
        }],
    };

    // 1. Valid HTTPS request through proxy with extra_ca_pem succeeds.
    let mut cfg_ok = ProxyConfig::new(policy.clone());
    cfg_ok.allow_private_ips_for_test = true;
    cfg_ok.extra_ca_pem = Some(ca_pem.clone());
    let proxy_ok = spawn_proxy(cfg_ok, Arc::clone(&resolver));
    let req_https = format!(
        "GET https://api.allowed.example:{tls_port}/data HTTP/1.1\r\nHost: api.allowed.example:{tls_port}\r\n\r\n"
    );
    let (st, resp) = send_raw(proxy_ok, req_https.as_bytes());
    assert_eq!(st, 200, "valid HTTPS request must succeed: {resp}");
    assert!(resp.ends_with("tls-ok"), "unexpected TLS body: {resp}");

    // 2. Untrusted/self-signed cert fails closed (502) without extra_ca_pem.
    let mut cfg_no_ca = ProxyConfig::new(policy.clone());
    cfg_no_ca.allow_private_ips_for_test = true;
    let proxy_no_ca = spawn_proxy(cfg_no_ca, Arc::clone(&resolver));
    let (st, resp) = send_raw(proxy_no_ca, req_https.as_bytes());
    assert_eq!(st, 502, "untrusted cert must fail closed with 502: {resp}");

    // 3. Certificate SAN/hostname mismatch fails closed (502).
    let (bad_port, bad_ca) = spawn_mock_tls_upstream("wrong-host.example");
    let bad_policy = EgressPolicy {
        policy_id: "tls-mismatch".into(),
        allowed_targets: vec![AllowedTarget {
            host: "api.allowed.example".into(),
            port: bad_port,
            allow_connect: false,
            force_tls: false,
            auth_header: None,
        }],
    };
    let mut cfg_mismatch = ProxyConfig::new(bad_policy);
    cfg_mismatch.allow_private_ips_for_test = true;
    cfg_mismatch.extra_ca_pem = Some(bad_ca);
    let proxy_mismatch = spawn_proxy(cfg_mismatch, Arc::clone(&resolver));
    let req_mismatch = format!(
        "GET https://api.allowed.example:{bad_port}/data HTTP/1.1\r\nHost: api.allowed.example:{bad_port}\r\n\r\n"
    );
    let (st, resp) = send_raw(proxy_mismatch, req_mismatch.as_bytes());
    assert_eq!(st, 502, "SAN mismatch must fail closed with 502: {resp}");

    // 4. CONNECT tunnel to allowlisted TLS server completes real rustls handshake end-to-end.
    let mut conn = TcpStream::connect(proxy_ok).expect("connect proxy for CONNECT");
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let connect_req = format!(
        "CONNECT api.allowed.example:{tls_port} HTTP/1.1\r\nHost: api.allowed.example:{tls_port}\r\n\r\n"
    );
    conn.write_all(connect_req.as_bytes()).unwrap();
    let mut hdr = Vec::new();
    let mut byte = [0u8; 1];
    while conn.read(&mut byte).unwrap_or(0) == 1 {
        hdr.push(byte[0]);
        if hdr.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let hdr_str = String::from_utf8_lossy(&hdr);
    assert!(
        hdr_str.starts_with("HTTP/1.1 200"),
        "CONNECT must return 200: {hdr_str}"
    );
    let tls_cfg =
        alembic_egress_proxy::build_tls_client_config(Some(&ca_pem)).expect("build client tls");
    let server_name = rustls::pki_types::ServerName::try_from("api.allowed.example").unwrap();
    let client_conn = rustls::ClientConnection::new(tls_cfg, server_name).unwrap();
    let mut tls_stream = rustls::StreamOwned::new(client_conn, conn);
    let inner_req = format!(
        "GET /tunnel HTTP/1.1\r\nHost: api.allowed.example:{tls_port}\r\nConnection: close\r\n\r\n"
    );
    tls_stream.write_all(inner_req.as_bytes()).unwrap();
    tls_stream.flush().unwrap();
    let mut inner_resp = String::new();
    let _ = tls_stream.read_to_string(&mut inner_resp);
    assert!(
        inner_resp.starts_with("HTTP/1.1 200") && inner_resp.ends_with("tls-ok"),
        "CONNECT TLS tunnel failed: {inner_resp}"
    );
}

#[test]
fn truncated_upstream_body_does_not_inject_502_mid_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind trunc upstream");
    let up_port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut req_buf = [0u8; 1024];
            let _ = s.read(&mut req_buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial");
            let _ = s.flush();
        }
    });

    let mut cfg = ProxyConfig::new(EgressPolicy {
        policy_id: "trunc".into(),
        allowed_targets: vec![AllowedTarget {
            host: "trunc.example".into(),
            port: up_port,
            allow_connect: false,
            force_tls: false,
            auth_header: None,
        }],
    });
    cfg.allow_private_ips_for_test = true;
    let resolver: Arc<dyn DnsResolver> =
        Arc::new(|_: &str, _: u16| Ok(vec!["127.0.0.1".parse().unwrap()]));
    let proxy = spawn_proxy(cfg, resolver);
    let req = format!(
        "GET http://trunc.example:{up_port}/data HTTP/1.1\r\nHost: trunc.example:{up_port}\r\n\r\n"
    );
    let (st, resp) = send_raw(proxy, req.as_bytes());
    assert_eq!(st, 200, "initial status must remain 200: {resp}");
    assert!(
        resp.contains("partial"),
        "partial bytes should arrive: {resp}"
    );
    assert!(
        !resp.contains("HTTP/1.1 502"),
        "proxy must never inject a second HTTP status mid-body: {resp}"
    );
}

#[test]
fn proxy_try_new_rejects_invalid_extra_ca_pem() {
    let mut cfg = ProxyConfig::new(EgressPolicy {
        policy_id: "ca".into(),
        allowed_targets: vec![],
    });
    cfg.extra_ca_pem = Some(b"not a valid pem".to_vec());
    let resolver: Arc<dyn DnsResolver> =
        Arc::new(|_: &str, _: u16| Ok(vec!["127.0.0.1".parse().unwrap()]));
    assert!(ProxyServer::try_new(cfg, resolver).is_err());
}

#[test]
fn host_side_auth_header_injection_upgrades_tls_strips_spoof_and_blocks_leaks() {
    use alembic_egress_proxy::{AuthHeaderSpec, ResolvedAuthHeader};
    use zeroize::Zeroizing;

    let cert = rcgen::generate_simple_self_signed(vec![
        "api.llm.example".to_owned(),
        "other.allowed.example".to_owned(),
    ])
    .unwrap();
    let ca_pem = cert.cert.pem().into_bytes();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    #[expect(
        deprecated,
        reason = "ring provider intentionally used for compact offline Nix builds"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der.into())
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let cfg = Arc::clone(&server_cfg);
            thread::spawn(move || {
                let Ok(sc) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut stream = rustls::StreamOwned::new(sc, conn);
                let mut buf = [0u8; 4096];
                let mut raw = Vec::new();
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&raw).into_owned();
                let resp = if text.starts_with("GET /redir ") {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: https://other.allowed.example:{tls_port}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                        text.len()
                    )
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        }
    });

    let mut cfg = ProxyConfig::new(EgressPolicy {
        policy_id: "llm-auth".into(),
        allowed_targets: vec![
            AllowedTarget {
                host: "api.llm.example".into(),
                port: tls_port,
                allow_connect: false,
                force_tls: true,
                auth_header: Some(AuthHeaderSpec {
                    header_name: "Authorization".into(),
                    value_prefix: "Bearer ".into(),
                    secret_id: "llm-key".into(),
                }),
            },
            AllowedTarget {
                host: "other.allowed.example".into(),
                port: tls_port,
                allow_connect: false,
                force_tls: true,
                auth_header: None,
            },
        ],
    });
    cfg.extra_ca_pem = Some(ca_pem.clone());
    cfg.allow_private_ips_for_test = true;
    cfg.injected_headers.insert(
        ("api.llm.example".into(), tls_port),
        ResolvedAuthHeader {
            header_name: "Authorization".into(),
            header_value: Zeroizing::new("Bearer real-host-secret".into()),
        },
    );
    let resolver: Arc<dyn DnsResolver> =
        Arc::new(|_: &str, _: u16| Ok(vec!["127.0.0.1".parse().unwrap()]));
    let proxy = spawn_proxy(cfg, Arc::clone(&resolver));

    // 1. Plain HTTP over proxy -> TLS upstream gets real secret and client spoof is stripped.
    let req_auth = format!(
        "GET http://api.llm.example:{tls_port}/v1/chat HTTP/1.1\r\nHost: api.llm.example:{tls_port}\r\nAuthorization: Bearer fake-client\r\n\r\n"
    );
    let (st, body) = send_raw(proxy, req_auth.as_bytes());
    assert_eq!(st, 200, "unexpected status: {body}");
    assert!(body.contains("Authorization: Bearer real-host-secret"));
    assert!(!body.contains("fake-client"));

    // 2. Second allowlisted host receives ZERO injected auth header.
    let req_other = format!(
        "GET http://other.allowed.example:{tls_port}/ok HTTP/1.1\r\nHost: other.allowed.example:{tls_port}\r\n\r\n"
    );
    let (st2, body2) = send_raw(proxy, req_other.as_bytes());
    assert_eq!(st2, 200, "unexpected status: {body2}");
    assert!(!body2.contains("real-host-secret"));
    assert!(!body2.to_ascii_lowercase().contains("authorization:"));

    // 3. CONNECT to auth-injected target returns 403.
    let req_conn = format!(
        "CONNECT api.llm.example:{tls_port} HTTP/1.1\r\nHost: api.llm.example:{tls_port}\r\n\r\n"
    );
    let (st3, _) = send_raw(proxy, req_conn.as_bytes());
    assert_eq!(st3, 403);

    // 4. 302 redirect from auth-injected target to second allowlisted host returns 403.
    let req_redir = format!(
        "GET http://api.llm.example:{tls_port}/redir HTTP/1.1\r\nHost: api.llm.example:{tls_port}\r\n\r\n"
    );
    let (st4, _) = send_raw(proxy, req_redir.as_bytes());
    assert_eq!(st4, 403);

    // 5. CR/LF in injected header name/value rejected by ProxyServer::try_new.
    for (name, val) in [
        ("Bad\r\nName", "ok"),
        ("Authorization", "Bearer bad\r\nval"),
    ] {
        let mut bad_cfg = ProxyConfig::new(EgressPolicy {
            policy_id: "bad".into(),
            allowed_targets: vec![],
        });
        bad_cfg.extra_ca_pem = Some(ca_pem.clone());
        bad_cfg.injected_headers.insert(
            ("api.llm.example".into(), tls_port),
            ResolvedAuthHeader {
                header_name: name.into(),
                header_value: Zeroizing::new(val.into()),
            },
        );
        assert!(ProxyServer::try_new(bad_cfg, Arc::clone(&resolver)).is_err());
    }
}

#[test]
fn sse_streaming_flushes_incrementally_and_respects_idle_read_timeout() {
    use std::sync::mpsc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_port = listener.local_addr().unwrap().port();
    let (chunk1_seen_tx, chunk1_seen_rx) = mpsc::channel::<()>();

    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let mut s = conn;
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.starts_with("GET /sse ") {
                // Pause longer than io_timeout (200ms) but shorter than idle_read_timeout (2s).
                thread::sleep(Duration::from_millis(350));
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let c1 = b"data: one\n\n";
                let c2 = b"data: two\n\n";
                let _ = s.write_all(head.as_bytes());
                let _ = write!(s, "{:x}\r\n", c1.len());
                let _ = s.write_all(c1);
                let _ = s.write_all(b"\r\n");
                let _ = s.flush();
                // Wait until the client ACTUALLY receives chunk 1 before sending chunk 2.
                if chunk1_seen_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
                    let _ = write!(s, "{:x}\r\n", c2.len());
                    let _ = s.write_all(c2);
                    let _ = s.write_all(b"\r\n0\r\n\r\n");
                    let _ = s.flush();
                }
            } else {
                // Hang longer than idle_read_timeout.
                thread::sleep(Duration::from_millis(400));
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        }
    });

    let resolver: Arc<dyn DnsResolver> =
        Arc::new(|_: &str, _: u16| Ok(vec!["127.0.0.1".parse().unwrap()]));
    let mut cfg = ProxyConfig::new(EgressPolicy {
        policy_id: "sse".into(),
        allowed_targets: vec![AllowedTarget {
            host: "sse.allowed.example".into(),
            port: up_port,
            allow_connect: false,
            force_tls: false,
            auth_header: None,
        }],
    });
    cfg.allow_private_ips_for_test = true;
    cfg.io_timeout = Duration::from_millis(200);
    cfg.idle_read_timeout = Duration::from_secs(2);
    let proxy = spawn_proxy(cfg.clone(), Arc::clone(&resolver));

    let mut client = TcpStream::connect(proxy).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let req = format!(
        "GET http://sse.allowed.example:{up_port}/sse HTTP/1.1\r\nHost: sse.allowed.example:{up_port}\r\n\r\n"
    );
    client.write_all(req.as_bytes()).unwrap();
    client.flush().unwrap();

    let mut acc = Vec::new();
    let mut buf = [0u8; 512];
    let mut signaled = false;
    loop {
        match client.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                acc.extend_from_slice(&buf[..n]);
                if !signaled && acc.windows(b"data: one".len()).any(|w| w == b"data: one") {
                    signaled = true;
                    chunk1_seen_tx.send(()).unwrap();
                }
            }
            Err(e) => panic!("SSE read failed: {e}"),
        }
    }
    let text = String::from_utf8_lossy(&acc);
    assert!(signaled, "chunk 1 never arrived before close: {text}");
    assert!(text.contains("data: two"), "missing chunk 2: {text}");

    // Now verify a short idle_read_timeout times out cleanly.
    cfg.idle_read_timeout = Duration::from_millis(150);
    let short_proxy = spawn_proxy(cfg, resolver);
    let req_slow = format!(
        "GET http://sse.allowed.example:{up_port}/slow HTTP/1.1\r\nHost: sse.allowed.example:{up_port}\r\n\r\n"
    );
    let (st, _) = send_raw(short_proxy, req_slow.as_bytes());
    assert_eq!(st, 502);
}

#[test]
fn chunked_request_forwards_with_injected_auth_and_blocks_smuggling() {
    use alembic_egress_proxy::{AuthHeaderSpec, ResolvedAuthHeader};
    use zeroize::Zeroizing;

    let cert = rcgen::generate_simple_self_signed(vec!["chunk.llm.example".to_owned()]).unwrap();
    let ca_pem = cert.cert.pem().into_bytes();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    #[expect(
        deprecated,
        reason = "ring provider intentionally used for compact offline Nix builds"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der.into())
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let cfg = Arc::clone(&server_cfg);
            thread::spawn(move || {
                let Ok(sc) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut stream = rustls::StreamOwned::new(sc, conn);
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if raw.windows(5).any(|w| w == b"0\r\n\r\n") {
                        break;
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    raw.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&raw);
                let _ = stream.flush();
            });
        }
    });

    let mut cfg = ProxyConfig::new(EgressPolicy {
        policy_id: "chunk-auth".into(),
        allowed_targets: vec![AllowedTarget {
            host: "chunk.llm.example".into(),
            port: tls_port,
            allow_connect: false,
            force_tls: true,
            auth_header: Some(AuthHeaderSpec {
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                secret_id: "llm-key".into(),
            }),
        }],
    });
    cfg.extra_ca_pem = Some(ca_pem);
    cfg.allow_private_ips_for_test = true;
    cfg.injected_headers.insert(
        ("chunk.llm.example".into(), tls_port),
        ResolvedAuthHeader {
            header_name: "Authorization".into(),
            header_value: Zeroizing::new("Bearer chunk-secret".into()),
        },
    );
    let resolver: Arc<dyn DnsResolver> =
        Arc::new(|_: &str, _: u16| Ok(vec!["127.0.0.1".parse().unwrap()]));
    let proxy = spawn_proxy(cfg, resolver);

    // Valid bounded chunked POST succeeds with canonical chunking + injected secret.
    let valid_req = format!(
        "POST http://chunk.llm.example:{tls_port}/v1/chat HTTP/1.1\r\n\
         Host: chunk.llm.example:{tls_port}\r\n\
         Authorization: Bearer spoof\r\n\
         Transfer-Encoding: chunked\r\n\r\n\
         5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    );
    let (st, body) = send_raw(proxy, valid_req.as_bytes());
    assert_eq!(st, 200, "valid chunked POST failed: {body}");
    assert!(body.contains("Authorization: Bearer chunk-secret"));
    assert!(!body.contains("spoof"));
    assert!(body.contains("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"));

    // Smuggling and malformed Transfer-Encoding variants must be rejected with 400.
    let bad_requests = [
        format!(
            "POST http://chunk.llm.example:{tls_port}/ HTTP/1.1\r\nHost: chunk.llm.example:{tls_port}\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ),
        format!(
            "POST http://chunk.llm.example:{tls_port}/ HTTP/1.1\r\nHost: chunk.llm.example:{tls_port}\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ),
        format!(
            "POST http://chunk.llm.example:{tls_port}/ HTTP/1.1\r\nHost: chunk.llm.example:{tls_port}\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"
        ),
        format!(
            "CONNECT chunk.llm.example:{tls_port} HTTP/1.1\r\nHost: chunk.llm.example:{tls_port}\r\nTransfer-Encoding: chunked\r\n\r\n"
        ),
        format!(
            "POST http://chunk.llm.example:{tls_port}/ HTTP/1.1\r\nHost: chunk.llm.example:{tls_port}\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n0\r\n\r\n"
        ),
        format!(
            "POST http://chunk.llm.example:{tls_port}/ HTTP/1.1\r\nHost: chunk.llm.example:{tls_port}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Smuggle: yes\r\n\r\n"
        ),
    ];
    for req in bad_requests {
        let (code, resp) = send_raw(proxy, req.as_bytes());
        assert_eq!(code, 400, "expected 400 for {req:?}, got {code}: {resp}");
        assert!(!resp.contains("chunk-secret"));
    }
}

#[test]
fn exhaustive_ssrf_ipv4_mapped_ipv6_and_redirect_matrix() {
    let blocked_ips = [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.0.0.1",
        "192.0.2.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
        "2001:0000:4136:e378::1",
        "2002:7f00:0001::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:100.64.0.1",
        "::ffff:169.254.169.254",
        "::ffff:172.16.0.1",
        "::ffff:192.168.1.1",
        "::ffff:0.0.0.0",
    ];
    for ip in blocked_ips {
        let parsed: std::net::IpAddr = ip.parse().unwrap();
        assert!(
            !alembic_egress_proxy::is_public_routable_ip(parsed),
            "IP {ip} must be blocked"
        );
    }
    for pub_ip in [
        "1.1.1.1",
        "8.8.8.8",
        "::ffff:8.8.8.8",
        "2606:4700:4700::1111",
    ] {
        let parsed: std::net::IpAddr = pub_ip.parse().unwrap();
        assert!(
            alembic_egress_proxy::is_public_routable_ip(parsed),
            "public IP {pub_ip} should be allowed"
        );
    }
    for raw in [
        "127.0.0.1",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "127.1",
        "0x7f.0.0.1",
        "[::1]",
        "fe80::1%eth0",
        "example.com:443",
        "user@example.com",
        "a..b.com",
        "-bad.example",
        "bad-.example",
        "127.0.0.999",
    ] {
        assert!(
            alembic_egress_proxy::normalize_domain_host(raw).is_none(),
            "host {raw:?} must be rejected"
        );
    }
    let policy = EgressPolicy {
        policy_id: "redir".into(),
        allowed_targets: vec![AllowedTarget {
            host: "allowed.example".into(),
            port: 443,
            allow_connect: false,
            force_tls: true,
            auth_header: None,
        }],
    };
    assert!(alembic_egress_proxy::is_redirect_location_allowed(
        "/relative/path",
        &policy
    ));
    assert!(alembic_egress_proxy::is_redirect_location_allowed(
        "https://allowed.example/next",
        &policy
    ));
    for bad_loc in [
        "//evil.example/path",
        "http://127.0.0.1/latest",
        "https://allowed.example\\@evil.example/",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://allowed.example:8443/wrong-port",
        "",
    ] {
        assert!(
            !alembic_egress_proxy::is_redirect_location_allowed(bad_loc, &policy),
            "redirect {bad_loc:?} must be blocked"
        );
    }
}
