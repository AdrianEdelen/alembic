#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use alembic_ab_boot::update_api::{
    UpdateRequest, UpdateResponse, UpdateResult, UpdateServer, bind_unix_socket, call_unix,
    serve_unix_listener_with_auth,
};
use alembic_ab_boot::{
    BootStore, GenerationMeta, Slot, sha256_bytes, sha256_file, sign_generation,
    verifying_key_from_signing_key,
};

const BOOT_SK: [u8; 32] = [0x11; 32];
const WRONG_BOOT_SK: [u8; 32] = [0x22; 32];
static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ab-boot-update-api-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn signed_gen(id: &str, version: u64, sv: u64, sha: String, sk: &[u8; 32]) -> GenerationMeta {
    sign_generation(
        &GenerationMeta {
            id: id.into(),
            image_sha256: sha,
            version,
            security_version: sv,
            signature_hex: String::new(),
        },
        sk,
    )
    .unwrap()
}

fn flip_first_hex_char(hex: &str) -> String {
    let mut chars: Vec<char> = hex.chars().collect();
    if let Some(first) = chars.first_mut() {
        *first = if *first == '0' { '1' } else { '0' };
    }
    chars.into_iter().collect()
}

fn spawn_update_server(root: &Path, allow: bool) -> (PathBuf, PathBuf) {
    let state_root = root.join("state");
    fs::create_dir_all(&state_root).unwrap();
    let store = BootStore::new(state_root.join("boot_state.json"));
    let gen1 = signed_gen("gen-1", 1, 5, "a".repeat(64), &BOOT_SK);
    store.init(Slot::A, gen1).unwrap();

    let vk = verifying_key_from_signing_key(&BOOT_SK);
    let server = Arc::new(UpdateServer::new(store, state_root.clone(), vk));
    let sock = root.join("os-update.sock");
    let listener = bind_unix_socket(&sock).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_with_auth(listener, server, move |_stream| {
            if allow {
                Ok(())
            } else {
                Err("unauthorized peer".into())
            }
        });
    });
    (sock, state_root)
}

#[test]
fn stage_upgrade_rejects_tampering_forged_sig_wrong_key_symlink_and_sv_downgrade() {
    let root = temp_dir("redteam");
    let (sock, state_root) = spawn_update_server(&root, true);

    let slot_b = state_root.join("slots").join("b").join("gen");
    fs::create_dir_all(slot_b.parent().unwrap()).unwrap();
    let sentinel = b"original-slot-b-sentinel";
    fs::write(&slot_b, sentinel).unwrap();

    let good_art = root.join("good-gen2.bin");
    let good_bytes = b"genuine-upgrade-binary";
    fs::write(&good_art, good_bytes).unwrap();
    let good_sha = sha256_bytes(good_bytes);
    let good_meta = signed_gen("gen-2", 2, 6, good_sha.clone(), &BOOT_SK);

    // 1. Tampered artifact bytes on disk.
    let tampered_art = root.join("tampered.bin");
    fs::write(&tampered_art, b"evil-modified-bytes").unwrap();
    assert!(matches!(
        call_unix(
            &sock,
            &UpdateRequest::StageUpgrade {
                generation: good_meta.id.clone(),
                version: good_meta.version,
                artifact_sha256: good_meta.image_sha256.clone(),
                security_version: good_meta.security_version,
                signature_hex: good_meta.signature_hex.clone(),
                artifact_path: tampered_art.display().to_string(),
            },
        )
        .unwrap(),
        UpdateResponse::Error { .. }
    ));

    // 2. Forged Ed25519 signature.
    assert!(matches!(
        call_unix(
            &sock,
            &UpdateRequest::StageUpgrade {
                generation: good_meta.id.clone(),
                version: good_meta.version,
                artifact_sha256: good_meta.image_sha256.clone(),
                security_version: good_meta.security_version,
                signature_hex: flip_first_hex_char(&good_meta.signature_hex),
                artifact_path: good_art.display().to_string(),
            },
        )
        .unwrap(),
        UpdateResponse::Error { .. }
    ));

    // 3. Valid signature from wrong key.
    let wrong_meta = signed_gen("gen-2", 2, 6, good_sha.clone(), &WRONG_BOOT_SK);
    assert!(matches!(
        call_unix(
            &sock,
            &UpdateRequest::StageUpgrade {
                generation: wrong_meta.id,
                version: wrong_meta.version,
                artifact_sha256: wrong_meta.image_sha256,
                security_version: wrong_meta.security_version,
                signature_hex: wrong_meta.signature_hex,
                artifact_path: good_art.display().to_string(),
            },
        )
        .unwrap(),
        UpdateResponse::Error { .. }
    ));

    // 4. Security-version downgrade (sv=4 < min_sv=5).
    let downgrade_meta = signed_gen("gen-2", 2, 4, good_sha.clone(), &BOOT_SK);
    assert!(matches!(
        call_unix(
            &sock,
            &UpdateRequest::StageUpgrade {
                generation: downgrade_meta.id,
                version: downgrade_meta.version,
                artifact_sha256: downgrade_meta.image_sha256,
                security_version: downgrade_meta.security_version,
                signature_hex: downgrade_meta.signature_hex,
                artifact_path: good_art.display().to_string(),
            },
        )
        .unwrap(),
        UpdateResponse::Error { .. }
    ));

    // 5. Non-monotonic version (version=1 <= current_max_version=1).
    let same_ver_meta = signed_gen("gen-dup", 1, 6, good_sha.clone(), &BOOT_SK);
    assert!(matches!(
        call_unix(
            &sock,
            &UpdateRequest::StageUpgrade {
                generation: same_ver_meta.id,
                version: same_ver_meta.version,
                artifact_sha256: same_ver_meta.image_sha256,
                security_version: same_ver_meta.security_version,
                signature_hex: same_ver_meta.signature_hex,
                artifact_path: good_art.display().to_string(),
            },
        )
        .unwrap(),
        UpdateResponse::Error { .. }
    ));

    // 6. Symlink artifact_path rejected.
    let link_art = root.join("link-gen2.bin");
    symlink(&good_art, &link_art).unwrap();
    assert!(matches!(
        call_unix(
            &sock,
            &UpdateRequest::StageUpgrade {
                generation: good_meta.id.clone(),
                version: good_meta.version,
                artifact_sha256: good_meta.image_sha256.clone(),
                security_version: good_meta.security_version,
                signature_hex: good_meta.signature_hex.clone(),
                artifact_path: link_art.display().to_string(),
            },
        )
        .unwrap(),
        UpdateResponse::Error { .. }
    ));

    // None of the rejected upgrades touched slots/b/gen or boot_state.json.
    assert_eq!(fs::read(&slot_b).unwrap(), sentinel);
    match call_unix(&sock, &UpdateRequest::Status {}).unwrap() {
        UpdateResponse::Ok {
            result: UpdateResult::Status { boot },
        } => {
            assert_eq!(boot.pending_slot, None);
            assert!(boot.gen_b.is_none());
        }
        other => panic!("unexpected status: {other:?}"),
    }

    // 7. Genuine signed upgrade stages atomically with 0o755, then ConfirmBoot raises min_sv.
    match call_unix(
        &sock,
        &UpdateRequest::StageUpgrade {
            generation: good_meta.id,
            version: good_meta.version,
            artifact_sha256: good_meta.image_sha256,
            security_version: good_meta.security_version,
            signature_hex: good_meta.signature_hex,
            artifact_path: good_art.display().to_string(),
        },
    )
    .unwrap()
    {
        UpdateResponse::Ok {
            result: UpdateResult::StageUpgrade { boot },
        } => {
            assert_eq!(boot.active_slot, Slot::A);
            assert_eq!(boot.pending_slot, Some(Slot::B));
            assert_eq!(boot.gen_b.as_ref().unwrap().id, "gen-2");
        }
        other => panic!("unexpected StageUpgrade: {other:?}"),
    }
    assert_eq!(sha256_file(&slot_b).unwrap(), good_sha);
    assert_eq!(
        fs::metadata(&slot_b).unwrap().permissions().mode() & 0o777,
        0o755
    );

    match call_unix(&sock, &UpdateRequest::ConfirmBoot { slot: Slot::B }).unwrap() {
        UpdateResponse::Ok {
            result: UpdateResult::ConfirmBoot { boot },
        } => {
            assert_eq!(boot.active_slot, Slot::B);
            assert_eq!(boot.pending_slot, None);
            assert_eq!(boot.min_security_version, 6);
        }
        other => panic!("unexpected ConfirmBoot: {other:?}"),
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn peer_auth_rejects_unauthorized_client_before_reading_bytes() {
    let root = temp_dir("peer-auth");
    let (sock, _) = spawn_update_server(&root, false);

    let stream = UnixStream::connect(&sock).unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0);
    let resp: UpdateResponse = serde_json::from_str(line.trim()).unwrap();
    assert!(matches!(resp, UpdateResponse::Error { message } if message.contains("unauthorized")));
    line.clear();
    assert_eq!(reader.read_line(&mut line).unwrap(), 0);

    let _ = fs::remove_dir_all(&root);
}
