//! Test-only 5-boot QEMU appliance selftest runner (`/opt/alembic/test-runner`).

#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use alembic_verify::selftest::{
    BootEnv, run_confirm_trial, run_selftest, run_verify_confirmed, run_verify_rollback,
    verify_trial_decision,
};

fn env_path(key: &str, default: &str) -> PathBuf {
    env::var_os(key)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

fn run(stage: &str) -> Result<(), String> {
    let boot_env = BootEnv::from_process_env();
    let state_root = env_path("ALEMBIC_STATE_ROOT", "/var/lib/alembic");
    let state_driver = env::var("ALEMBIC_STATE_DRIVER").unwrap_or_else(|_| "btrfs".to_string());
    let control_sock = env_path("ALEMBIC_CONTROL_SOCK", "/run/alembic/control.sock");
    let planner_sock = env_path("ALEMBIC_PLANNER_SOCK", "/run/alembic/planner.sock");
    let os_update_sock = env_path("ALEMBIC_OS_UPDATE_SOCK", "/run/alembic/os-update.sock");
    let seed_binary = env_path("ALEMBIC_SEED_BINARY", "/bin/alembicd");
    let seed_gen_meta = env_path("ALEMBIC_SEED_GEN_META", "/opt/alembic/seed-gen.json");
    let gen2_meta = env_path("ALEMBIC_GEN2_META", "/opt/alembic/gen-2.json");
    let gen3_meta = env_path("ALEMBIC_GEN3_META", "/opt/alembic/gen-3.json");

    match stage {
        "selftest" => run_selftest(
            &control_sock,
            &planner_sock,
            &os_update_sock,
            &state_root,
            &seed_binary,
            &gen2_meta,
            state_driver == "btrfs",
        ),
        "trial-crash" => verify_trial_decision(&boot_env),
        "verify-rollback" => run_verify_rollback(
            &boot_env,
            &control_sock,
            &os_update_sock,
            &state_root,
            &seed_binary,
            &gen3_meta,
        ),
        "confirm-trial" => run_confirm_trial(&boot_env, &os_update_sock),
        "verify-confirmed" => run_verify_confirmed(
            &boot_env,
            &control_sock,
            &os_update_sock,
            &state_root,
            &seed_binary,
            &seed_gen_meta,
        ),
        other => Err(format!(
            "unknown selftest stage {other:?} (expected selftest|trial-crash|verify-rollback|confirm-trial|verify-confirmed)"
        )),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(stage) = args.first().map(String::as_str) else {
        eprintln!(
            "Usage: alembic-appliance-selftest <selftest|trial-crash|verify-rollback|confirm-trial|verify-confirmed>"
        );
        return ExitCode::from(2);
    };
    match run(stage) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("alembic-appliance-selftest ({stage}): {err}");
            ExitCode::FAILURE
        }
    }
}
