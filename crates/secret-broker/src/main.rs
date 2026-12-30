#![forbid(unsafe_code)]

use std::env;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use alembic_gatekeeper::persist::O_NOFOLLOW;
use alembic_secret_broker::{
    KEY_LEN, MAX_SECRET_VALUE_BYTES, SecretVault, decode_key_bytes, read_catalog,
};
use zeroize::Zeroizing;

const USAGE: &str = "\
Usage: alembic-secrets --vault <file> [--key-file <file>] <command> [args...]

Commands:
  seal <secret-id> --consumer <consumer-id>   Seal secret from stdin into vault
  list                                        List sealed secret IDs and consumers
  verify [secret-id]                          Verify AEAD integrity of secrets";

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    let (mut vault, mut key_file, mut i) = (None, None, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--vault" => {
                vault = Some(PathBuf::from(args.get(i + 1).ok_or("--vault needs path")?));
                i += 2;
            }
            "--key-file" => {
                key_file = Some(PathBuf::from(
                    args.get(i + 1).ok_or("--key-file needs path")?,
                ));
                i += 2;
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => break,
        }
    }
    let vault_path = vault.ok_or_else(|| format!("missing --vault <file>\n\n{USAGE}"))?;
    let cmd = &args[i..];
    match cmd.first().map(String::as_str) {
        Some("list") if cmd.len() == 1 => {
            for (id, e) in read_catalog(&vault_path)
                .map_err(|e| e.to_string())?
                .entries
            {
                println!("{id}\t{}", e.consumer_id);
            }
            Ok(())
        }
        Some("seal") if cmd.len() == 4 && cmd[2] == "--consumer" => {
            let max_bytes = MAX_SECRET_VALUE_BYTES as u64;
            let mut plain = Zeroizing::new(Vec::new());
            io::stdin()
                .take(max_bytes + 1)
                .read_to_end(&mut plain)
                .map_err(|e| format!("stdin read failed: {e}"))?;
            if plain.len() as u64 > max_bytes {
                return Err(format!("secret exceeds {max_bytes} byte limit"));
            }
            let mut v = SecretVault::open(&vault_path, load_key(key_file.as_deref())?)
                .map_err(|e| e.to_string())?;
            v.seal(&cmd[1], &cmd[3], &plain)
                .map_err(|e| e.to_string())?;
            println!("sealed {} for consumer {}", cmd[1], cmd[3]);
            Ok(())
        }
        Some("verify") if cmd.len() <= 2 => {
            let v = SecretVault::open(&vault_path, load_key(key_file.as_deref())?)
                .map_err(|e| e.to_string())?;
            let n = v
                .verify(cmd.get(1).map(String::as_str))
                .map_err(|e| e.to_string())?;
            println!("verified {n} secret(s)");
            Ok(())
        }
        _ => Err(format!("invalid command\n\n{USAGE}")),
    }
}

fn load_key(path: Option<&Path>) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    let p = path.ok_or("missing --key-file <file>")?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(p)
        .map_err(|e| format!("key read failed: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("key metadata failed: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("key file {} must be a regular file", p.display()));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "key file {} permissions too open (require mode 0600 or 0400)",
            p.display()
        ));
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.read_to_end(&mut raw)
        .map_err(|e| format!("key read failed: {e}"))?;
    decode_key_bytes(&raw).map_err(|e| e.to_string())
}
