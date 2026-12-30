//! Zero-privilege MCP server speaking strictly to `alembicd` `planner.sock`.

#![forbid(unsafe_code)]

use std::env;
use std::io::{self, BufReader};
use std::path::PathBuf;
use std::process::ExitCode;

use alembic_mcp::{default_planner_socket, serve_stdio};

fn print_usage() {
    eprintln!(
        "alembic-mcp — Zero-privilege MCP stdio bridge for Alembic planner.sock\n\
         Usage:\n\
         \x20 alembic-mcp [--socket <path>]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut socket: PathBuf = default_planner_socket();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--socket" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: missing value for --socket");
                    print_usage();
                    return ExitCode::from(1);
                };
                socket = PathBuf::from(val);
                i += 2;
            }
            s if s.starts_with("--socket=") => {
                let val = &s["--socket=".len()..];
                if val.is_empty() {
                    eprintln!("error: empty value for --socket");
                    return ExitCode::from(1);
                }
                socket = PathBuf::from(val);
                i += 1;
            }
            other => {
                eprintln!("error: unknown argument '{other}'");
                print_usage();
                return ExitCode::from(1);
            }
        }
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    if let Err(err) = serve_stdio(&socket, BufReader::new(stdin.lock()), stdout.lock()) {
        eprintln!("error: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
