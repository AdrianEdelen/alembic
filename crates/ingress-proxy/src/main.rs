#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::process::ExitCode;
use std::sync::Arc;

use alembic_ingress_proxy::{IngressConfig, IngressServer, IngressServerConfig, serve_tcp};

const USAGE: &str = "Usage: alembic-ingress-proxy --config <routes.json> --listen <ip:port>";

fn main() -> ExitCode {
    let (mut args, mut config_path, mut listen) = (env::args().skip(1), None, None);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => config_path = args.next(),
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
    let (Some(config_path), Some(listen)) = (config_path, listen) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let config: IngressConfig = match fs::read_to_string(&config_path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: failed loading config '{config_path}': {e}");
            return ExitCode::from(2);
        }
    };
    let addr: SocketAddr = match listen.parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ERROR: invalid listen address '{listen}': {e}");
            return ExitCode::from(2);
        }
    };
    let listener = match TcpListener::bind(addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("ERROR: failed binding {addr}: {e}");
            return ExitCode::from(1);
        }
    };
    eprintln!(
        "alembic-ingress-proxy listening on {addr} (routes={})",
        config.routes.len()
    );
    let server = Arc::new(IngressServer::new(IngressServerConfig::new(config)));
    if let Err(e) = serve_tcp(listener, server) {
        eprintln!("ERROR: proxy listener failed: {e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
