#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use pureos_gatekeeper::{AdmissionDecision, SystemSpec, admit_workspace};

fn load_and_check(path: &Path) -> Result<AdmissionDecision, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    let spec: SystemSpec = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse '{}': {e}", path.display()))?;
    Ok(admit_workspace(&spec))
}

fn format_verdict(decision: &AdmissionDecision) -> String {
    if decision.admitted {
        format!("ADMIT spec_hash={}", decision.spec_hash)
    } else {
        let reasons = decision
            .reasons
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        format!("DENY: {reasons} spec_hash={}", decision.spec_hash)
    }
}

fn collect_json_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory '{}': {e}", dir.display()))?;
    let mut files = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|e| format!("directory entry error in '{}': {e}", dir.display()))?
            .path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            files.push(path);
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(format!("no .json fixtures found in '{}'", dir.display()));
    }
    Ok(files)
}

fn expected_verdict_from_name(path: &Path) -> Option<bool> {
    let name = path.file_name()?.to_str()?;
    if name.contains("_admit_") {
        Some(true)
    } else if name.contains("_deny_") {
        Some(false)
    } else {
        None
    }
}

fn run_check(path: &Path) -> ExitCode {
    match load_and_check(path) {
        Ok(decision) => {
            println!("{}", format_verdict(&decision));
            if decision.admitted {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::from(2)
        }
    }
}

fn run_check_dir(dir: &Path) -> ExitCode {
    let files = match collect_json_files(dir) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::from(2);
        }
    };
    let mut failed = false;
    for path in files {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("<unknown>");
        match load_and_check(&path) {
            Ok(decision) => {
                println!("{name}: {}", format_verdict(&decision));
                if let Some(expected) = expected_verdict_from_name(&path)
                    && decision.admitted != expected
                {
                    eprintln!(
                        "MISMATCH on {name}: expected {}, got {}",
                        if expected { "ADMIT" } else { "DENY" },
                        if decision.admitted { "ADMIT" } else { "DENY" }
                    );
                    failed = true;
                }
            }
            Err(err) => {
                eprintln!("ERROR: {err}");
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_diff_check(dir: &Path, lean_script: &Path) -> ExitCode {
    let files = match collect_json_files(dir) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::from(2);
        }
    };
    let mut mismatches = 0usize;
    for path in &files {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("<unknown>");
        let rust_decision = match load_and_check(path) {
            Ok(d) => d,
            Err(err) => {
                eprintln!("ERROR (rust) on {name}: {err}");
                mismatches += 1;
                continue;
            }
        };
        let rust_tag = if rust_decision.admitted {
            "ADMIT"
        } else {
            "DENY"
        };

        let output = match Command::new("lean")
            .arg("--run")
            .arg(lean_script)
            .arg(path)
            .output()
        {
            Ok(o) => o,
            Err(err) => {
                eprintln!("ERROR spawning lean on {name}: {err}");
                mismatches += 1;
                continue;
            }
        };
        if !output.status.success() {
            eprintln!(
                "ERROR (lean exit {:?}) on {name}: {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            );
            mismatches += 1;
            continue;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let lean_line = stdout.trim();
        let mut parts = lean_line.split_whitespace();
        let lean_tag = parts.next().unwrap_or("");
        let lean_hash = parts.next().unwrap_or("");
        let expected_hash_field = format!("spec_hash={}", rust_decision.spec_hash);

        let expected_ok = expected_verdict_from_name(path)
            .map(|exp| exp == rust_decision.admitted)
            .unwrap_or(true);

        if lean_tag != rust_tag || lean_hash != expected_hash_field || !expected_ok {
            eprintln!(
                "DIFF MISMATCH on {name}: rust=({rust_tag} {expected_hash_field}) lean=({lean_line})"
            );
            mismatches += 1;
        } else {
            println!("OK {name}: {rust_tag} {expected_hash_field}");
        }
    }
    if mismatches == 0 {
        println!(
            "Differential verification passed across {} fixtures (Rust == Lean).",
            files.len()
        );
        ExitCode::SUCCESS
    } else {
        eprintln!("Differential verification failed with {mismatches} mismatch(es).");
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match args.as_slice() {
        [_, cmd, path] if cmd == "check" => run_check(Path::new(path)),
        [_, cmd, dir] if cmd == "check-dir" => run_check_dir(Path::new(dir)),
        [_, cmd, dir, lean_script] if cmd == "diff-check" => {
            run_diff_check(Path::new(dir), Path::new(lean_script))
        }
        _ => {
            eprintln!(
                "Usage:\n  pureos-gatekeeper check <fixture.json>\n  pureos-gatekeeper check-dir <dir>\n  pureos-gatekeeper diff-check <dir> <CheckFixture.lean>"
            );
            ExitCode::from(2)
        }
    }
}
