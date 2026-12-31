#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use alembic_egress_proxy::{EgressPolicy, ProxyConfig, ProxyServer, serve_tcp, serve_unix};

const USAGE: &str =
    "Usage: alembic-egress-proxy --policy <policy.json> --listen <addr_or_unix_path>";

fn main() -> ExitCode {
    let (mut args, mut policy_path, mut listen) = (env::args().skip(1), None, None);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--policy" => policy_path = args.next(),
            "--listen" => listen = args.next(),
            "-h" | "--help" => {
                eprintln!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("ERROR: unknown argument '{other}'\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(policy_path), Some(listen)) = (policy_path, listen) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let policy: EgressPolicy = match fs::read_to_string(&policy_path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ERROR: failed loading policy '{policy_path}': {e}");
            return ExitCode::from(2);
        }
    };
    eprintln!(
        "alembic-egress-proxy listening on {listen} (policy={}, targets={})",
        policy.policy_id,
        policy.allowed_targets.len()
    );
    let server = match ProxyServer::try_new(
        ProxyConfig::new(policy),
        Arc::new(alembic_egress_proxy::SystemDnsResolver),
    ) {
        Ok(srv) => Arc::new(srv),
        Err(err) => {
            eprintln!("error: init egress proxy: {err}");
            return ExitCode::from(1);
        }
    };
    let unix_path = listen.strip_prefix("unix:").or_else(|| {
        (listen.starts_with('/') || listen.starts_with("./")).then_some(listen.as_str())
    });
    let res = match unix_path {
        Some(p) => serve_unix(Path::new(p), server),
        None => match listen.parse::<SocketAddr>() {
            Ok(addr) => TcpListener::bind(addr).and_then(|l| serve_tcp(l, server)),
            Err(e) => {
                eprintln!("ERROR: invalid listen address '{listen}': {e}");
                return ExitCode::from(2);
            }
        },
    };
    if let Err(e) = res {
        eprintln!("ERROR: proxy listener failed: {e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
