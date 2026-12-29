//! Standalone QEMU runtime selftest binary (no `ab-boot` or `appliance-init` dependencies).

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    alembic_verify::runtime_selftest::run_main()
}
