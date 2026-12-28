#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use alembic_gatekeeper::{
    AdmissionDecision, SystemSpec, admit_workspace_with_keys, decode_hex_array,
};

const TRUSTED_KEYS_FILENAME: &str = "trusted_override_pubkeys.json";

fn load_trusted_pubkeys(path: &Path) -> Result<Vec<[u8; 32]>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read trusted keys '{}': {e}", path.display()))?;
    let hex_keys: Vec<String> = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse trusted keys '{}': {e}", path.display()))?;
    let mut keys = Vec::with_capacity(hex_keys.len());
    for (idx, hex) in hex_keys.iter().enumerate() {
        let key = decode_hex_array::<32>(hex).ok_or_else(|| {
            format!(
                "invalid 64-char hex Ed25519 pubkey at index {idx} in '{}'",
                path.display()
            )
        })?;
        keys.push(key);
    }
    Ok(keys)
}

fn load_and_check(path: &Path, trusted_pubkeys: &[[u8; 32]]) -> Result<AdmissionDecision, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    let spec: SystemSpec = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse '{}': {e}", path.display()))?;
    Ok(admit_workspace_with_keys(&spec, trusted_pubkeys))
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
        if path.file_name().and_then(|s| s.to_str()) == Some(TRUSTED_KEYS_FILENAME) {
            continue;
        }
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

fn run_check(path: &Path, trusted_pubkeys: &[[u8; 32]]) -> ExitCode {
    match load_and_check(path, trusted_pubkeys) {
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

fn run_check_dir(dir: &Path, trusted_pubkeys: &[[u8; 32]]) -> ExitCode {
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
        match load_and_check(&path, trusted_pubkeys) {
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

fn parse_trusted_keys_flag(args: &[String]) -> Result<(Vec<[u8; 32]>, Vec<String>), String> {
    let mut trusted_keys = Vec::new();
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--trusted-keys" {
            let Some(path) = args.get(i + 1) else {
                return Err("--trusted-keys requires a path to a JSON array of hex pubkeys".into());
            };
            trusted_keys.extend(load_trusted_pubkeys(Path::new(path))?);
            i += 2;
        } else {
            positional.push(args[i].clone());
            i += 1;
        }
    }
    Ok((trusted_keys, positional))
}

fn usage() {
    eprintln!(
        "Usage:\n  alembic-gatekeeper check [--trusted-keys <keys.json>] <fixture.json>\n  alembic-gatekeeper check-dir [--trusted-keys <keys.json>] <dir>"
    );
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let (trusted_keys, positional) = match parse_trusted_keys_flag(&raw_args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::from(2);
        }
    };
    let refs: Vec<&str> = positional.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["check", path] => run_check(Path::new(path), &trusted_keys),
        ["check-dir", dir] => run_check_dir(Path::new(dir), &trusted_keys),
        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}
