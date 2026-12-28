#![forbid(unsafe_code)]

use std::env;
use std::io;
use std::process::ExitCode;

use alembicctl::{VmmBranchRunner, execute};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let runner = VmmBranchRunner::from_env();
    let stdin = io::stdin();
    let mut stdin_lock = stdin.lock();
    let stdout = io::stdout();
    let mut stdout_lock = stdout.lock();
    let stderr = io::stderr();
    let mut stderr_lock = stderr.lock();

    match execute(
        &args,
        &runner,
        &mut stdin_lock,
        &mut stdout_lock,
        &mut stderr_lock,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
