#![forbid(unsafe_code)]

use std::env;
use std::io;
use std::process::ExitCode;

use alembicctl::{Command, execute, parse_cli, run_agent_with_stdin};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let stdout = io::stdout();
    let mut stdout_lock = stdout.lock();
    let stderr = io::stderr();
    let mut stderr_lock = stderr.lock();

    let res = match parse_cli(&args) {
        Ok(parsed) => match parsed.command {
            Command::Agent {
                volumes,
                rootfs,
                egress,
                ttl_secs,
                command,
            } => run_agent_with_stdin(
                &parsed.global,
                io::stdin(),
                &mut stdout_lock,
                &mut stderr_lock,
                volumes,
                rootfs,
                egress,
                ttl_secs,
                command,
            ),
            _ => {
                let stdin = io::stdin();
                let mut stdin_lock = stdin.lock();
                execute(&args, &mut stdin_lock, &mut stdout_lock, &mut stderr_lock)
            }
        },
        Err(err) => Err(err),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(alembicctl::CliError::PolicyDeniedPrinted) => ExitCode::FAILURE,
        Err(alembicctl::CliError::AgentExited {
            session_id,
            exit_code,
        }) => {
            eprintln!("alembicctl: agent session {session_id} exited with code {exit_code}");
            ExitCode::from(exit_code.clamp(1, 255) as u8)
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
