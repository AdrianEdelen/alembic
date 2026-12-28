#![forbid(unsafe_code)]

use alembic_ab_boot::{
    BootStore, GenerationMeta, Slot, parse_signing_key_hex, parse_verifying_key_hex, sha256_file,
    sign_generation, verifying_key_from_signing_key,
};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "Usage:
  alembic-ab init      --state <path> --slot <a|b> --id <id> --version <u64> (--sha256 <hex> | --artifact <file> | --file <file>) [--security-version <u64>] [--signature-hex <hex>]
  alembic-ab stage     --state <path> --id <id> --version <u64> (--sha256 <hex> | --artifact <file> | --file <file>) [--security-version <u64>] [--signature-hex <hex>] [--verifying-key-hex <hex>] [--tries <u8>]
  alembic-ab select    --state <path> [--verifying-key-hex <hex>]
  alembic-ab confirm   --state <path> --slot <a|b>
  alembic-ab status    --state <path>
  alembic-ab sign-gen  --id <id> --version <u64> (--sha256 <hex> | --file <file> | --artifact <file>) [--security-version <u64>] (--signing-key-file <path> | --signing-key-hex <hex>)
  alembic-ab pubkey    (--signing-key-file <path> | --signing-key-hex <hex>)";

fn next_val(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn print_json<T: serde::Serialize>(val: &T) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(val).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(USAGE.into());
    };
    let (mut state_path, mut slot, mut id, mut version) = (None, None, None, None);
    let (mut sha256, mut artifact, mut tries) = (None, None, 1u8);
    let (
        mut security_version,
        mut signature_hex,
        mut signing_key_hex,
        mut signing_key_file,
        mut verifying_key_hex,
    ) = (0u64, String::new(), None, None, None);

    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--state" => state_path = Some(PathBuf::from(next_val(args, &mut i, flag)?)),
            "--slot" => {
                slot = Some(
                    next_val(args, &mut i, flag)?
                        .parse::<Slot>()
                        .map_err(|e| e.to_string())?,
                );
            }
            "--id" => id = Some(next_val(args, &mut i, flag)?),
            "--version" => {
                let raw = next_val(args, &mut i, flag)?;
                version = Some(
                    raw.parse()
                        .map_err(|_| format!("invalid --version '{raw}'"))?,
                );
            }
            "--security-version" => {
                let raw = next_val(args, &mut i, flag)?;
                security_version = raw
                    .parse()
                    .map_err(|_| format!("invalid --security-version '{raw}'"))?;
            }
            "--signature-hex" => signature_hex = next_val(args, &mut i, flag)?,
            "--signing-key-hex" => signing_key_hex = Some(next_val(args, &mut i, flag)?),
            "--signing-key-file" => {
                signing_key_file = Some(PathBuf::from(next_val(args, &mut i, flag)?))
            }
            "--verifying-key-hex" => verifying_key_hex = Some(next_val(args, &mut i, flag)?),
            "--sha256" => sha256 = Some(next_val(args, &mut i, flag)?),
            "--artifact" | "--file" => {
                artifact = Some(PathBuf::from(next_val(args, &mut i, flag)?))
            }
            "--tries" => {
                let raw = next_val(args, &mut i, flag)?;
                tries = raw
                    .parse()
                    .map_err(|_| format!("invalid --tries '{raw}'"))?;
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown argument '{other}'\n{USAGE}")),
        }
        i += 1;
    }

    let build_meta = || -> Result<GenerationMeta, String> {
        let digest = match (sha256, artifact) {
            (Some(hex), None) => hex,
            (None, Some(path)) => sha256_file(&path).map_err(|e| e.to_string())?,
            (Some(_), Some(_)) => {
                return Err("pass either --sha256 or --file/--artifact, not both".into());
            }
            (None, None) => return Err("missing --sha256 or --file/--artifact".into()),
        };
        Ok(GenerationMeta {
            id: id.ok_or("missing --id")?,
            image_sha256: digest,
            version: version.ok_or("missing --version")?,
            security_version,
            signature_hex,
        })
    };

    let load_signing_key = || -> Result<[u8; 32], String> {
        let key_hex = match (signing_key_file, signing_key_hex) {
            (Some(path), None) => fs::read_to_string(&path)
                .map_err(|e| format!("read signing key file {}: {e}", path.display()))?
                .trim()
                .to_string(),
            (None, Some(hex)) => hex,
            (Some(_), Some(_)) => {
                return Err("pass either --signing-key-file or --signing-key-hex, not both".into());
            }
            (None, None) => {
                return Err("missing --signing-key-file <path> or --signing-key-hex <hex>".into());
            }
        };
        parse_signing_key_hex(&key_hex).map_err(|e| e.to_string())
    };

    if cmd == "pubkey" {
        let signing_key = load_signing_key()?;
        let vk = verifying_key_from_signing_key(&signing_key);
        let hex: String = vk.iter().map(|b| format!("{b:02x}")).collect();
        println!("{hex}");
        return Ok(());
    }

    if cmd == "sign-gen" {
        let signing_key = load_signing_key()?;
        let signed = sign_generation(&build_meta()?, &signing_key).map_err(|e| e.to_string())?;
        return print_json(&signed);
    }

    let store = BootStore::new(state_path.ok_or("missing --state <path>")?);

    match cmd {
        "init" => print_json(
            &store
                .init(slot.unwrap_or(Slot::A), build_meta()?)
                .map_err(|e| e.to_string())?,
        ),
        "stage" => {
            let meta = build_meta()?;
            let next = if let Some(vk_hex) = verifying_key_hex {
                let vk = parse_verifying_key_hex(&vk_hex).map_err(|e| e.to_string())?;
                store
                    .verify_and_stage_update(meta, tries, &vk)
                    .map_err(|e| e.to_string())?
            } else {
                store.stage_update(meta, tries).map_err(|e| e.to_string())?
            };
            print_json(&next)
        }
        "select" => {
            let d = if let Some(vk_hex) = verifying_key_hex {
                let vk = parse_verifying_key_hex(&vk_hex).map_err(|e| e.to_string())?;
                store
                    .select_verified_boot_slot(&vk)
                    .map_err(|e| e.to_string())?
            } else {
                store.select_boot_slot().map_err(|e| e.to_string())?
            };
            print_json(&d)
        }
        "confirm" => print_json(
            &store
                .confirm_boot(slot.ok_or("missing --slot <a|b>")?)
                .map_err(|e| e.to_string())?,
        ),
        "status" => print_json(&store.load().map_err(|e| e.to_string())?),
        other => Err(format!("unknown subcommand '{other}'\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("alembic-ab: {msg}");
            ExitCode::FAILURE
        }
    }
}
