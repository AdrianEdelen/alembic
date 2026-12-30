#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use alembic_secret_broker::{
    SecretError, SecretVault, VaultCatalog, hex_decode, hex_encode, read_catalog,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alembic-secret-redteam-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn flip_first_hex_byte(hex: &str) -> String {
    let mut bytes = hex_decode(hex).expect("valid hex");
    bytes[0] ^= 0x01;
    hex_encode(&bytes)
}

fn mutate_catalog(vault_path: &Path, f: impl FnOnce(&mut VaultCatalog)) {
    let mut catalog = read_catalog(vault_path).expect("read catalog");
    f(&mut catalog);
    let json = serde_json::to_vec_pretty(&catalog).expect("serialize catalog");
    fs::write(vault_path, json).expect("write mutated catalog");
}

#[test]
fn tampered_ciphertext_bitflip_is_rejected() {
    let tmp = TempDir::new("ct-flip");
    let vault_path = tmp.path().join("vault.json");
    let key = SecretVault::generate_key();

    let mut vault = SecretVault::open(&vault_path, key.clone()).unwrap();
    vault
        .seal("db_pass", "postgres", b"super-secret-db-pw")
        .unwrap();

    mutate_catalog(&vault_path, |cat| {
        let entry = cat.entries.get_mut("db_pass").unwrap();
        entry.ciphertext_hex = flip_first_hex_byte(&entry.ciphertext_hex);
    });

    let reloaded = SecretVault::open(&vault_path, key).unwrap();
    let err = reloaded
        .unseal_for_consumer("db_pass", "postgres", &["db_pass"])
        .unwrap_err();
    assert!(
        matches!(err, SecretError::AuthenticationFailed),
        "expected AuthenticationFailed, got {err:?}"
    );
    assert!(matches!(
        reloaded.verify(None),
        Err(SecretError::AuthenticationFailed)
    ));
}

#[test]
fn tampered_nonce_is_rejected() {
    let tmp = TempDir::new("nonce-flip");
    let vault_path = tmp.path().join("vault.json");
    let key = SecretVault::generate_key();

    let mut vault = SecretVault::open(&vault_path, key.clone()).unwrap();
    vault.seal("api_token", "worker", b"tok_live_9999").unwrap();

    mutate_catalog(&vault_path, |cat| {
        let entry = cat.entries.get_mut("api_token").unwrap();
        entry.nonce_hex = flip_first_hex_byte(&entry.nonce_hex);
    });

    let reloaded = SecretVault::open(&vault_path, key).unwrap();
    let err = reloaded
        .unseal_for_consumer("api_token", "worker", &["api_token"])
        .unwrap_err();
    assert!(
        matches!(err, SecretError::AuthenticationFailed),
        "expected AuthenticationFailed, got {err:?}"
    );
}

#[test]
fn swapped_ciphertext_across_secrets_or_consumers_fails_aad() {
    let tmp = TempDir::new("aad-swap");
    let vault_path = tmp.path().join("vault.json");
    let key = SecretVault::generate_key();

    let mut vault = SecretVault::open(&vault_path, key.clone()).unwrap();
    vault
        .seal("secret_a", "svc_alpha", b"alpha-secret")
        .unwrap();
    vault.seal("secret_b", "svc_beta", b"beta-secret").unwrap();
    vault
        .seal("secret_c", "svc_alpha", b"alpha-other-secret")
        .unwrap();

    // Attack 1: Swap nonce+ciphertext between two secrets with different consumers.
    let swap1 = tmp.path().join("swap1.json");
    fs::copy(&vault_path, &swap1).unwrap();
    mutate_catalog(&swap1, |cat| {
        let b_nonce = cat.entries["secret_b"].nonce_hex.clone();
        let b_ct = cat.entries["secret_b"].ciphertext_hex.clone();
        let a = cat.entries.get_mut("secret_a").unwrap();
        a.nonce_hex = b_nonce;
        a.ciphertext_hex = b_ct;
    });
    let v1 = SecretVault::open(&swap1, key.clone()).unwrap();
    assert!(matches!(
        v1.unseal_for_consumer("secret_a", "svc_alpha", &["secret_a"]),
        Err(SecretError::AuthenticationFailed)
    ));

    // Attack 2: Swap nonce+ciphertext between two secrets bound to the SAME consumer.
    let swap2 = tmp.path().join("swap2.json");
    fs::copy(&vault_path, &swap2).unwrap();
    mutate_catalog(&swap2, |cat| {
        let c_nonce = cat.entries["secret_c"].nonce_hex.clone();
        let c_ct = cat.entries["secret_c"].ciphertext_hex.clone();
        let a = cat.entries.get_mut("secret_a").unwrap();
        a.nonce_hex = c_nonce;
        a.ciphertext_hex = c_ct;
    });
    let v2 = SecretVault::open(&swap2, key.clone()).unwrap();
    assert!(matches!(
        v2.unseal_for_consumer("secret_a", "svc_alpha", &["secret_a"]),
        Err(SecretError::AuthenticationFailed)
    ));

    // Attack 3: Retarget consumer_id metadata on disk from svc_alpha -> svc_beta.
    let swap3 = tmp.path().join("swap3.json");
    fs::copy(&vault_path, &swap3).unwrap();
    mutate_catalog(&swap3, |cat| {
        cat.entries.get_mut("secret_a").unwrap().consumer_id = "svc_beta".into();
    });
    let v3 = SecretVault::open(&swap3, key).unwrap();
    assert!(matches!(
        v3.unseal_for_consumer("secret_a", "svc_beta", &["secret_a"]),
        Err(SecretError::AuthenticationFailed)
    ));
}

#[test]
fn undeclared_or_wrong_consumer_is_rejected() {
    let tmp = TempDir::new("authz");
    let vault_path = tmp.path().join("vault.json");
    let key = SecretVault::generate_key();

    let mut vault = SecretVault::open(&vault_path, key).unwrap();
    vault
        .seal("tls_key", "ingress", b"private-key-bytes")
        .unwrap();

    // Right consumer, but secret missing from declared_secrets.
    let err = vault
        .unseal_for_consumer("tls_key", "ingress", &["other_secret"])
        .unwrap_err();
    assert!(matches!(err, SecretError::Unauthorized(_)));

    // Empty declared_secrets.
    let empty: [&str; 0] = [];
    let err = vault
        .unseal_for_consumer("tls_key", "ingress", &empty)
        .unwrap_err();
    assert!(matches!(err, SecretError::Unauthorized(_)));

    // Wrong consumer, even if it lists tls_key in declared_secrets.
    let err = vault
        .unseal_for_consumer("tls_key", "untrusted_worker", &["tls_key"])
        .unwrap_err();
    assert!(matches!(err, SecretError::Unauthorized(_)));

    // Unauthorized inject_into_ram_dir must fail without creating ram_dir.
    let denied_dir = tmp.path().join("should-not-exist");
    assert!(matches!(
        vault.inject_into_ram_dir(&denied_dir, "tls_key", "untrusted_worker", &["tls_key"]),
        Err(SecretError::Unauthorized(_))
    ));
    assert!(!denied_dir.exists());

    // Authorized consumer succeeds.
    let plain = vault
        .unseal_for_consumer("tls_key", "ingress", &["tls_key"])
        .unwrap();
    assert_eq!(&*plain, b"private-key-bytes");
}

#[test]
fn plaintext_never_appears_on_disk_and_nonces_are_fresh() {
    let tmp = TempDir::new("disk-inspect");
    let vault_path = tmp.path().join("vault.json");
    let key = SecretVault::generate_key();
    let needle = b"ALEMBIC-CANARY-PLAINTEXT-SECRET-9876543210";

    let mut vault = SecretVault::open(&vault_path, key).unwrap();
    vault.seal("canary", "web", needle).unwrap();
    assert_eq!(vault.list(), vec![("canary", "web")]);
    assert!(format!("{vault:?}").contains("<redacted>"));

    let on_disk = fs::read(&vault_path).unwrap();
    assert!(
        !on_disk.windows(needle.len()).any(|w| w == needle),
        "raw plaintext leaked into vault file on disk"
    );
    let needle_hex = hex_encode(needle);
    assert!(
        !on_disk
            .windows(needle_hex.len())
            .any(|w| w == needle_hex.as_bytes()),
        "hex-encoded plaintext leaked into vault file on disk"
    );

    let mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "vault file should be 0o600");

    let first = read_catalog(&vault_path).unwrap().entries["canary"].clone();
    vault.seal("canary", "web", needle).unwrap();
    let second = read_catalog(&vault_path).unwrap().entries["canary"].clone();
    assert_ne!(first.nonce_hex, second.nonce_hex, "nonce must be fresh");
    assert_ne!(
        first.ciphertext_hex, second.ciphertext_hex,
        "re-sealed ciphertext must differ with fresh nonce"
    );
}

#[test]
fn raii_drop_zero_wipes_and_removes_injected_secret_dir() {
    let tmp = TempDir::new("raii-drop");
    let vault_path = tmp.path().join("vault.json");
    let ram_dir = tmp.path().join("ram-mount").join("ws-42");
    let key = SecretVault::generate_key();
    let secret = b"ephemeral-ram-secret-payload-xyz";

    let mut vault = SecretVault::open(&vault_path, key).unwrap();
    vault.seal("ws_token", "ws-42", secret).unwrap();

    let injected = vault
        .inject_into_ram_dir(&ram_dir, "ws_token", "ws-42", &["ws_token"])
        .unwrap();
    let secret_path = injected.secret_path().to_path_buf();

    assert_eq!(
        fs::metadata(&ram_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&secret_path).unwrap().permissions().mode() & 0o777,
        0o400
    );
    assert_eq!(fs::read(&secret_path).unwrap(), secret);

    // Hold an open read-only fd to the inode across Drop so we can prove in-place zeroing.
    let mut held_fd = File::open(&secret_path).unwrap();
    drop(injected);

    assert!(
        !secret_path.exists(),
        "secret file must be unlinked on Drop"
    );
    assert!(!ram_dir.exists(), "ram_dir must be removed on Drop");

    held_fd.seek(SeekFrom::Start(0)).unwrap();
    let mut wiped = Vec::new();
    held_fd.read_to_end(&mut wiped).unwrap();
    assert_eq!(wiped.len(), secret.len());
    assert!(
        wiped.iter().all(|&b| b == 0),
        "inode bytes were not zero-wiped before unlink: {wiped:?}"
    );
}

#[test]
fn path_traversal_and_symlink_injection_are_rejected() {
    let tmp = TempDir::new("traversal");
    let vault_path = tmp.path().join("vault.json");
    let key = SecretVault::generate_key();
    let mut vault = SecretVault::open(&vault_path, key).unwrap();

    let bad_ids = [
        "",
        "../escape",
        "a/b",
        "a\\b",
        ".hidden",
        "..",
        ".",
        "foo..bar",
        "bad\0id",
        "-leading-dash",
    ];
    for bad in bad_ids {
        assert!(
            matches!(vault.seal(bad, "svc", b"x"), Err(SecretError::InvalidId(_))),
            "seal accepted bad secret_id {bad:?}"
        );
        assert!(
            matches!(vault.seal("ok", bad, b"x"), Err(SecretError::InvalidId(_))),
            "seal accepted bad consumer_id {bad:?}"
        );
        assert!(
            matches!(
                vault.unseal_for_consumer(bad, "svc", &[bad]),
                Err(SecretError::InvalidId(_))
            ),
            "unseal accepted bad secret_id {bad:?}"
        );
    }

    vault.seal("good_secret", "svc", b"classified").unwrap();

    // ParentDir in ram_dir rejected.
    let bad_ram = tmp.path().join("a").join("..").join("escape");
    assert!(matches!(
        vault.inject_into_ram_dir(&bad_ram, "good_secret", "svc", &["good_secret"]),
        Err(SecretError::UnsafePath(_))
    ));

    // Symlinked ram_dir rejected.
    let real_target = tmp.path().join("real-target");
    fs::create_dir_all(&real_target).unwrap();
    let link_dir = tmp.path().join("symlink-ram");
    symlink(&real_target, &link_dir).unwrap();
    assert!(matches!(
        vault.inject_into_ram_dir(&link_dir, "good_secret", "svc", &["good_secret"]),
        Err(SecretError::UnsafePath(_))
    ));

    // Pre-planted symlink at target secret file rejected (O_CREAT|O_EXCL refuses to follow).
    let existing_ram = tmp.path().join("preplanted-ram");
    fs::create_dir_all(&existing_ram).unwrap();
    let victim = tmp.path().join("victim.txt");
    fs::write(&victim, b"untouched").unwrap();
    symlink(&victim, existing_ram.join("good_secret")).unwrap();
    assert!(
        vault
            .inject_into_ram_dir(&existing_ram, "good_secret", "svc", &["good_secret"])
            .is_err()
    );
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");
}

#[test]
fn wrong_master_key_is_rejected() {
    let tmp = TempDir::new("wrong-key");
    let vault_path = tmp.path().join("vault.json");
    let key_a = SecretVault::generate_key();
    let key_b = SecretVault::generate_key();

    let mut vault = SecretVault::open(&vault_path, key_a).unwrap();
    vault.seal("jwt_key", "auth", b"signing-secret").unwrap();

    let wrong = SecretVault::open(&vault_path, key_b).unwrap();
    assert!(matches!(
        wrong.unseal_for_consumer("jwt_key", "auth", &["jwt_key"]),
        Err(SecretError::AuthenticationFailed)
    ));
}

#[test]
fn cli_seal_list_verify_roundtrip_and_tamper_detection() {
    let tmp = TempDir::new("cli");
    let vault_path = tmp.path().join("vault.json");
    let key_path = tmp.path().join("master.key");
    let key = SecretVault::generate_key();
    fs::write(&key_path, hex_encode(&*key)).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();

    let bin = env!("CARGO_BIN_EXE_alembic-secrets");
    let open_key = Command::new(bin)
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--key-file",
            key_path.to_str().unwrap(),
            "verify",
        ])
        .output()
        .unwrap();
    assert!(
        !open_key.status.success(),
        "world-readable key must fail closed"
    );
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let plaintext = b"cli-secret-never-echo-me";

    let mut child = Command::new(bin)
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--key-file",
            key_path.to_str().unwrap(),
            "seal",
            "db_url",
            "--consumer",
            "api",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(plaintext).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "seal failed: {:?}", out);
    assert!(!out.stdout.windows(plaintext.len()).any(|w| w == plaintext));

    let list = Command::new(bin)
        .args(["--vault", vault_path.to_str().unwrap(), "list"])
        .output()
        .unwrap();
    assert!(list.status.success());
    assert_eq!(String::from_utf8_lossy(&list.stdout).trim(), "db_url\tapi");

    let verify = Command::new(bin)
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--key-file",
            key_path.to_str().unwrap(),
            "verify",
        ])
        .output()
        .unwrap();
    assert!(verify.status.success());
    assert!(
        !verify
            .stdout
            .windows(plaintext.len())
            .any(|w| w == plaintext)
    );

    mutate_catalog(&vault_path, |cat| {
        let entry = cat.entries.get_mut("db_url").unwrap();
        entry.ciphertext_hex = flip_first_hex_byte(&entry.ciphertext_hex);
    });

    let verify_bad = Command::new(bin)
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--key-file",
            key_path.to_str().unwrap(),
            "verify",
            "db_url",
        ])
        .output()
        .unwrap();
    assert!(!verify_bad.status.success());
}

#[test]
fn sweep_stale_ram_dirs_zero_wipes_and_removes_crash_leftovers() {
    let tmp = TempDir::new("sweep");
    let stale = tmp.path().join("alembic-sec-99999");
    fs::create_dir_all(&stale).unwrap();
    let secret_file = stale.join("api_token");
    fs::write(&secret_file, b"leaked-after-sigkill").unwrap();

    let unrelated = tmp.path().join("keep-me");
    fs::create_dir_all(&unrelated).unwrap();

    let mut held = File::open(&secret_file).unwrap();
    let swept = alembic_secret_broker::sweep_stale_ram_dirs(tmp.path(), "alembic-sec-");
    assert_eq!(swept, 1);
    assert!(!stale.exists());
    assert!(unrelated.exists());

    held.seek(SeekFrom::Start(0)).unwrap();
    let mut wiped = Vec::new();
    held.read_to_end(&mut wiped).unwrap();
    assert!(wiped.iter().all(|&b| b == 0));
}

#[test]
fn multi_secret_injection_and_raii_drop_zero_wipes_all_files() {
    let tmp = TempDir::new("multi-raii");
    let vault_path = tmp.path().join("vault.json");
    let ram_dir = tmp.path().join("ram-multi").join("ws-multi");
    let key = SecretVault::generate_key();

    let s1 = b"first-api-token-secret-111";
    let s2 = b"second-db-password-secret-222222";
    let s3 = b"third-signing-key-3333";

    let mut vault = SecretVault::open(&vault_path, key).unwrap();
    vault.seal("api_token", "ws-multi", s1).unwrap();
    vault.seal("db_pass", "ws-multi", s2).unwrap();
    vault.seal("signing_key", "ws-multi", s3).unwrap();
    vault
        .seal("foreign_secret", "other-svc", b"must-never-appear")
        .unwrap();

    let injected = vault
        .inject_many_into_ram_dir(
            &ram_dir,
            "ws-multi",
            &["api_token", "db_pass", "signing_key"],
        )
        .unwrap();

    assert_eq!(
        fs::metadata(&ram_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let paths: Vec<PathBuf> = injected
        .secret_paths()
        .into_iter()
        .map(Path::to_path_buf)
        .collect();
    assert_eq!(paths.len(), 3);
    assert!(!ram_dir.join("foreign_secret").exists());

    let expected: [(&[u8], PathBuf); 3] = [
        (s1.as_slice(), paths[0].clone()),
        (s2.as_slice(), paths[1].clone()),
        (s3.as_slice(), paths[2].clone()),
    ];
    let mut held_fds = Vec::new();
    for (want, path) in &expected {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o400
        );
        assert_eq!(fs::read(path).unwrap(), *want);
        held_fds.push((want.len(), File::open(path).unwrap()));
    }

    drop(injected);

    for (_, path) in &expected {
        assert!(
            !path.exists(),
            "injected secret file {} must be unlinked on Drop",
            path.display()
        );
    }
    assert!(!ram_dir.exists(), "ram_dir must be removed on Drop");

    for (orig_len, mut fd) in held_fds {
        fd.seek(SeekFrom::Start(0)).unwrap();
        let mut wiped = Vec::new();
        fd.read_to_end(&mut wiped).unwrap();
        assert_eq!(wiped.len(), orig_len);
        assert!(
            wiped.iter().all(|&b| b == 0),
            "inode bytes were not zero-wiped before unlink: {wiped:?}"
        );
    }
}

#[test]
fn multi_secret_partial_failure_rolls_back_all_written_files_and_dir() {
    let tmp = TempDir::new("multi-rollback");
    let vault_path = tmp.path().join("vault.json");
    let key = SecretVault::generate_key();

    let mut vault = SecretVault::open(&vault_path, key).unwrap();
    vault.seal("api_token", "ws-rb", b"token-alpha").unwrap();
    vault.seal("db_pass", "ws-rb", b"pass-beta").unwrap();
    vault
        .seal("other_secret", "other-svc", b"forbidden-gamma")
        .unwrap();

    // 1. Empty declared_secrets rejected without creating ram_dir.
    let empty_dir = tmp.path().join("empty-dir");
    let empty: [&str; 0] = [];
    assert!(matches!(
        vault.inject_many_into_ram_dir(&empty_dir, "ws-rb", &empty),
        Err(SecretError::InvalidId(_))
    ));
    assert!(!empty_dir.exists());

    // 2. Second secret bound to another consumer fails before creating ram_dir.
    let unauth_dir = tmp.path().join("unauth-dir");
    assert!(matches!(
        vault.inject_many_into_ram_dir(&unauth_dir, "ws-rb", &["api_token", "other_secret"]),
        Err(SecretError::Unauthorized(_))
    ));
    assert!(!unauth_dir.exists());

    // 3. Duplicate secret ID writes first file, fails create_new on second, and rolls back file + dir.
    let dup_dir = tmp.path().join("dup-dir");
    assert!(matches!(
        vault.inject_many_into_ram_dir(&dup_dir, "ws-rb", &["api_token", "api_token"]),
        Err(SecretError::Io(_))
    ));
    assert!(!dup_dir.join("api_token").exists());
    assert!(
        !dup_dir.exists(),
        "ram_dir must be removed on partial-write rollback"
    );

    // 4. Pre-planted symlink on second secret rolls back already-written first secret and leaves victim intact.
    let symlink_dir = tmp.path().join("symlink-rollback");
    fs::create_dir_all(&symlink_dir).unwrap();
    let victim = tmp.path().join("victim.txt");
    fs::write(&victim, b"untouched-victim").unwrap();
    symlink(&victim, symlink_dir.join("db_pass")).unwrap();

    assert!(
        vault
            .inject_many_into_ram_dir(&symlink_dir, "ws-rb", &["api_token", "db_pass"])
            .is_err()
    );
    assert!(
        !symlink_dir.join("api_token").exists(),
        "first written secret must be wiped & unlinked on partial failure"
    );
    assert_eq!(fs::read(&victim).unwrap(), b"untouched-victim");
}

#[test]
fn concurrent_seals_preserve_all_entries_and_recover_stale_pid_lock() {
    use std::thread;

    let tmp = TempDir::new("concurrent-seal");
    let vault_path = tmp.path().join("vault.json");
    let lock_path = tmp.path().join("vault.json.lock");
    let key = SecretVault::generate_key();

    // 1. Pre-plant a stale lockfile pointing at a non-existent PID and verify recovery.
    fs::write(&lock_path, "999999999\n").unwrap();
    let mut init_vault = SecretVault::open(&vault_path, key.clone()).unwrap();
    init_vault.seal("seed", "svc-0", b"seed-val").unwrap();
    // Persistent flock lockfile stays on disk and never blocks unlocked recovery.
    assert!(lock_path.exists());

    // 2. Concurrent seals across 8 threads must never overwrite each other.
    let mut handles = Vec::new();
    for t in 0..8usize {
        let vp = vault_path.clone();
        let k = key.clone();
        handles.push(thread::spawn(move || {
            let mut v = SecretVault::open(&vp, k).unwrap();
            for j in 0..4usize {
                let id = format!("sec_{t}_{j}");
                let consumer = format!("svc_{t}");
                let val = format!("payload-{t}-{j}");
                v.seal(&id, &consumer, val.as_bytes()).unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert!(
        lock_path.exists(),
        "persistent flock lockfile stays on disk"
    );
    let reloaded = SecretVault::open(&vault_path, key).unwrap();
    assert_eq!(reloaded.list().len(), 1 + 8 * 4);
    for t in 0..8usize {
        for j in 0..4usize {
            let id = format!("sec_{t}_{j}");
            let consumer = format!("svc_{t}");
            let plain = reloaded
                .unseal_for_consumer(&id, &consumer, &[id.as_str()])
                .unwrap();
            assert_eq!(&*plain, format!("payload-{t}-{j}").as_bytes());
        }
    }
}
