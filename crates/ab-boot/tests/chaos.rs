#![forbid(unsafe_code)]

use alembic_ab_boot::{
    BootDecision, BootError, BootStore, GenerationMeta, Slot, parse_signing_key_hex,
    parse_verifying_key_hex, sha256_bytes, sign_generation, verify_generation_signature,
    verifying_key_from_signing_key,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_store(label: &str) -> (PathBuf, BootStore) {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "alembic-ab-chaos-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let store = BootStore::new(dir.join("boot_state.json"));
    (dir, store)
}

fn meta(id: &str, version: u64) -> GenerationMeta {
    GenerationMeta {
        id: id.to_string(),
        image_sha256: sha256_bytes(format!("{id}:{version}").as_bytes()),
        version,
        security_version: 0,
        signature_hex: String::new(),
    }
}

fn meta_sv(id: &str, version: u64, security_version: u64) -> GenerationMeta {
    GenerationMeta {
        id: id.to_string(),
        image_sha256: sha256_bytes(format!("{id}:{version}:{security_version}").as_bytes()),
        version,
        security_version,
        signature_hex: String::new(),
    }
}

#[test]
fn mid_write_crash_ignores_corrupted_tmp_file() {
    let (dir, store) = temp_store("mid-write");
    let gen1 = meta("gen-1", 1);
    store.init(Slot::A, gen1.clone()).expect("init gen-1");

    // Simulate power loss mid-write while updating boot_state.json.tmp:
    // partial, truncated, non-UTF8 / malformed JSON left in .tmp.
    fs::write(
        dir.join("boot_state.json.tmp"),
        b"{\"active_slot\": \"b\", \"gen_b\": TRUNCATED",
    )
    .expect("write partial tmp");

    let loaded = store.load().expect("loader must ignore .tmp");
    assert_eq!(loaded.active_slot, Slot::A);
    assert_eq!(loaded.slot_gen(Slot::A), Some(&gen1));
    assert_eq!(loaded.pending_slot, None);

    let decision = store.select_boot_slot().expect("boot clean slot A");
    assert_eq!(
        decision,
        BootDecision::Confirmed {
            slot: Slot::A,
            generation: gen1,
        }
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn forced_failure_during_trial_boot_auto_rolls_back() {
    let (dir, store) = temp_store("trial-crash");
    let gen1 = meta("gen-1", 1);
    let gen2 = meta("gen-2-crash", 2);

    store.init(Slot::A, gen1.clone()).expect("init gen-1");
    let staged = store.stage_update(gen2.clone(), 1).expect("stage gen-2");
    assert_eq!(staged.active_slot, Slot::A);
    assert_eq!(staged.pending_slot, Some(Slot::B));
    assert_eq!(staged.remaining_tries, 1);

    // Boot 1 after stage: enters Trial on Slot B (Gen 2) and decrements tries -> 0.
    let trial = store.select_boot_slot().expect("trial boot");
    assert_eq!(
        trial,
        BootDecision::Trial {
            slot: Slot::B,
            generation: gen2,
        }
    );
    let after_trial_select = store.load().expect("load after trial select");
    assert_eq!(after_trial_select.remaining_tries, 0);
    assert_eq!(after_trial_select.active_slot, Slot::A);

    // Simulated panic / power cut BEFORE confirm_boot!
    // Next boot sees pending_slot=Some(B) with remaining_tries==0 -> automatic rollback to Slot A.
    let rollback = store.select_boot_slot().expect("auto rollback");
    assert_eq!(
        rollback,
        BootDecision::RolledBack {
            slot: Slot::A,
            generation: gen1.clone(),
            failed_slot: Slot::B,
        }
    );

    let post_rollback = store.load().expect("load post rollback");
    assert_eq!(post_rollback.active_slot, Slot::A);
    assert_eq!(post_rollback.pending_slot, None);
    assert_eq!(post_rollback.remaining_tries, 0);
    assert_eq!(post_rollback.last_rollback_from, Some(Slot::B));

    // Subsequent normal boot stays cleanly confirmed on Slot A (Gen 1).
    let steady = store.select_boot_slot().expect("steady boot");
    assert_eq!(
        steady,
        BootDecision::Confirmed {
            slot: Slot::A,
            generation: gen1,
        }
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn clean_upgrade_and_symmetric_ab_cycling() {
    let (dir, store) = temp_store("clean-upgrade");
    let gen1 = meta("gen-1", 1);
    let gen3 = meta("gen-3", 3);
    let gen4 = meta("gen-4", 4);

    store.init(Slot::A, gen1).expect("init gen-1");
    store.stage_update(gen3.clone(), 1).expect("stage gen-3");

    assert_eq!(
        store.select_boot_slot().expect("trial gen-3"),
        BootDecision::Trial {
            slot: Slot::B,
            generation: gen3.clone(),
        }
    );

    let confirmed = store.confirm_boot(Slot::B).expect("confirm slot B");
    assert_eq!(confirmed.active_slot, Slot::B);
    assert_eq!(confirmed.pending_slot, None);
    assert_eq!(confirmed.remaining_tries, 0);

    // Next boot stays cleanly on Gen 3 (Slot B).
    assert_eq!(
        store.select_boot_slot().expect("confirmed gen-3"),
        BootDecision::Confirmed {
            slot: Slot::B,
            generation: gen3,
        }
    );

    // Follow-up upgrade cycles back from Slot B -> Slot A cleanly.
    store.stage_update(gen4.clone(), 1).expect("stage gen-4");
    assert_eq!(
        store.select_boot_slot().expect("trial gen-4"),
        BootDecision::Trial {
            slot: Slot::A,
            generation: gen4.clone(),
        }
    );
    store.confirm_boot(Slot::A).expect("confirm slot A");
    assert_eq!(
        store.select_boot_slot().expect("confirmed gen-4"),
        BootDecision::Confirmed {
            slot: Slot::A,
            generation: gen4,
        }
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn double_stage_and_wrong_confirm_slot_fail_closed() {
    let (dir, store) = temp_store("fail-closed");
    let gen1 = meta("gen-1", 1);
    let gen2 = meta("gen-2", 2);
    let gen3 = meta("gen-3", 3);

    store.init(Slot::A, gen1.clone()).expect("init gen-1");

    // Confirming when nothing is pending must fail closed.
    assert!(matches!(
        store.confirm_boot(Slot::A),
        Err(BootError::WrongConfirmSlot {
            expected: None,
            got: Slot::A
        })
    ));

    // Stage Gen 2 into Slot B.
    store.stage_update(gen2.clone(), 1).expect("stage gen-2");

    // Double-stage attempt while Slot B is still pending must fail closed.
    assert!(matches!(
        store.stage_update(gen3, 1),
        Err(BootError::PendingUpdateActive(Slot::B))
    ));

    // Confirming the wrong slot (Slot A instead of pending Slot B) must fail closed.
    assert!(matches!(
        store.confirm_boot(Slot::A),
        Err(BootError::WrongConfirmSlot {
            expected: Some(Slot::B),
            got: Slot::A
        })
    ));

    // Verify active slot A and staged slot B were completely untouched.
    let state = store.load().expect("state intact");
    assert_eq!(state.active_slot, Slot::A);
    assert_eq!(state.slot_gen(Slot::A), Some(&gen1));
    assert_eq!(state.slot_gen(Slot::B), Some(&gen2));
    assert_eq!(state.pending_slot, Some(Slot::B));
    assert_eq!(state.remaining_tries, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multi_try_exhaustion_and_invalid_inputs_fail_closed() {
    let (dir, store) = temp_store("multi-try");
    let gen1 = meta("gen-1", 1);
    let gen2 = meta("gen-2", 2);

    store.init(Slot::A, gen1.clone()).expect("init gen-1");

    // Zero tries rejected.
    assert!(matches!(
        store.stage_update(gen2.clone(), 0),
        Err(BootError::ZeroTries)
    ));

    // Empty, path-traversal, and shell-metacharacter generation IDs rejected (prevents PID 1 eval injection).
    for bad_id in ["   ", "gen-1; rm -rf /", "gen\n1", "../escape", "$(id)"] {
        assert!(matches!(
            store.stage_update(
                GenerationMeta {
                    id: bad_id.to_string(),
                    image_sha256: gen2.image_sha256.clone(),
                    version: 2,
                    security_version: 0,
                    signature_hex: String::new(),
                },
                1
            ),
            Err(BootError::InvalidGeneration(_))
        ));
    }
    assert!(matches!(
        store.stage_update(
            GenerationMeta {
                id: "bad-sha".to_string(),
                image_sha256: "not-a-sha256".to_string(),
                version: 2,
                security_version: 0,
                signature_hex: String::new(),
            },
            1
        ),
        Err(BootError::InvalidGeneration(_))
    ));

    // Two-try staging: two crashes consume tries 2->1->0, 3rd boot rolls back.
    store.stage_update(gen2.clone(), 2).expect("stage 2 tries");
    assert_eq!(
        store.select_boot_slot().expect("trial 1"),
        BootDecision::Trial {
            slot: Slot::B,
            generation: gen2.clone(),
        }
    );
    assert_eq!(
        store.select_boot_slot().expect("trial 2"),
        BootDecision::Trial {
            slot: Slot::B,
            generation: gen2,
        }
    );
    assert_eq!(
        store.select_boot_slot().expect("rollback on 3rd boot"),
        BootDecision::RolledBack {
            slot: Slot::A,
            generation: gen1,
            failed_slot: Slot::B,
        }
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn corrupted_state_file_fails_closed() {
    let (dir, store) = temp_store("corrupted-state");
    fs::write(store.path(), b"{not valid json").expect("write corrupted state");
    assert!(matches!(store.load(), Err(BootError::Json(_))));

    // Active slot pointing at missing generation must also fail closed.
    fs::write(
        store.path(),
        br#"{"active_slot":"a","gen_a":null,"gen_b":null,"pending_slot":null,"remaining_tries":0}"#,
    )
    .expect("write malformed state");
    assert!(matches!(store.load(), Err(BootError::MalformedState(_))));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_end_to_end_stage_crash_rollback_and_confirm() {
    use std::process::Command;

    let (dir, store) = temp_store("cli-e2e");
    let bin = env!("CARGO_BIN_EXE_alembic-ab");
    let state = store.path().to_str().expect("utf8 path");

    let art1 = dir.join("gen1.img");
    let art2 = dir.join("gen2.img");
    let art3 = dir.join("gen3.img");
    fs::write(&art1, b"gen-1-artifact").expect("write art1");
    fs::write(&art2, b"gen-2-crashing").expect("write art2");
    fs::write(&art3, b"gen-3-healthy").expect("write art3");

    let run = |args: &[&str]| {
        Command::new(bin)
            .args(args)
            .output()
            .expect("spawn alembic-ab")
    };

    // Init Slot A with gen-1 via --artifact.
    let out = run(&[
        "init",
        "--state",
        state,
        "--slot",
        "a",
        "--id",
        "gen-1",
        "--version",
        "1",
        "--artifact",
        art1.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "init failed: {:?}", out);

    // Stage gen-2 (tries=1), trial boot, skip confirm (crash), next select rolls back.
    let out = run(&[
        "stage",
        "--state",
        state,
        "--id",
        "gen-2",
        "--version",
        "2",
        "--artifact",
        art2.to_str().unwrap(),
        "--tries",
        "1",
    ]);
    assert!(out.status.success());

    let out = run(&["select", "--state", state]);
    assert!(out.status.success());
    let dec: BootDecision = serde_json::from_slice(&out.stdout).expect("parse trial decision JSON");
    assert!(matches!(
        dec,
        BootDecision::Trial {
            slot: Slot::B,
            ref generation,
        } if generation.id == "gen-2"
    ));

    // Confirming wrong slot A fails with non-zero exit code.
    let bad_confirm = run(&["confirm", "--state", state, "--slot", "a"]);
    assert!(!bad_confirm.status.success());

    // Next boot without confirm automatically rolls back to gen-1 (Slot A).
    let out = run(&["select", "--state", state]);
    assert!(out.status.success());
    let dec: BootDecision =
        serde_json::from_slice(&out.stdout).expect("parse rollback decision JSON");
    assert!(matches!(
        dec,
        BootDecision::RolledBack {
            slot: Slot::A,
            ref generation,
            failed_slot: Slot::B,
        } if generation.id == "gen-1"
    ));

    // Stage gen-3, trial boot, confirm Slot B, next boot is confirmed Slot B.
    assert!(
        run(&[
            "stage",
            "--state",
            state,
            "--id",
            "gen-3",
            "--version",
            "3",
            "--artifact",
            art3.to_str().unwrap(),
        ])
        .status
        .success()
    );
    assert!(run(&["select", "--state", state]).status.success());
    assert!(
        run(&["confirm", "--state", state, "--slot", "b"])
            .status
            .success()
    );

    let out = run(&["select", "--state", state]);
    assert!(out.status.success());
    let dec: BootDecision =
        serde_json::from_slice(&out.stdout).expect("parse confirmed decision JSON");
    assert!(matches!(
        dec,
        BootDecision::Confirmed {
            slot: Slot::B,
            ref generation,
        } if generation.id == "gen-3"
    ));

    let status = run(&["status", "--state", state]);
    assert!(status.status.success());
    assert!(String::from_utf8_lossy(&status.stdout).contains("\"active_slot\": \"b\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stale_lock_from_dead_pid_recovers_cleanly() {
    let (dir, store) = temp_store("stale-lock");
    let gen1 = meta("gen-1", 1);
    store.init(Slot::A, gen1.clone()).expect("init gen-1");

    let lock_path = dir.join("boot_state.json.lock");
    fs::write(&lock_path, b"99999999\n").expect("write dead-pid lock");

    let decision = store
        .select_boot_slot()
        .expect("select_boot_slot must recover from dead-PID lock");
    assert_eq!(
        decision,
        BootDecision::Confirmed {
            slot: Slot::A,
            generation: gen1.clone(),
        }
    );
    assert!(
        !lock_path.exists(),
        "stale lock file must be cleaned up after recovery"
    );

    // Explicit boot-time clear_stale_lock also removes any leftover lock (e.g., reused PID 1).
    fs::write(&lock_path, format!("{}\n", std::process::id())).expect("write same-pid lock");
    store.clear_stale_lock().expect("clear_stale_lock");
    assert!(!lock_path.exists());
    assert_eq!(
        store.select_boot_slot().expect("select after clear"),
        BootDecision::Confirmed {
            slot: Slot::A,
            generation: gen1,
        }
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn red_team_signature_tampering_wrong_key_and_malleability_rejected() {
    let sk_bytes = [0x11u8; 32];
    let vk_bytes = verifying_key_from_signing_key(&sk_bytes);
    let wrong_vk = verifying_key_from_signing_key(&[0x22u8; 32]);

    let base = meta_sv("gen-signed-1", 1, 7);
    let signed = sign_generation(&base, &sk_bytes).expect("sign generation");
    assert_eq!(signed.signature_hex.len(), 128);
    assert!(
        signed
            .signature_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "signature_hex must be lowercase hex"
    );
    verify_generation_signature(&signed, &vk_bytes).expect("valid signature verifies");

    // 1. Tampered image_sha256 rejected.
    let mut bad_sha = signed.clone();
    bad_sha.image_sha256 = sha256_bytes(b"evil-image");
    assert!(matches!(
        verify_generation_signature(&bad_sha, &vk_bytes),
        Err(BootError::InvalidSignature(_))
    ));

    // 2. Tampered id rejected.
    let mut bad_id = signed.clone();
    bad_id.id = "gen-signed-2".to_string();
    assert!(matches!(
        verify_generation_signature(&bad_id, &vk_bytes),
        Err(BootError::InvalidSignature(_))
    ));

    // 3. Tampered version rejected.
    let mut bad_ver = signed.clone();
    bad_ver.version = 2;
    assert!(matches!(
        verify_generation_signature(&bad_ver, &vk_bytes),
        Err(BootError::InvalidSignature(_))
    ));

    // 4. Tampered security_version rejected.
    let mut bad_sv = signed.clone();
    bad_sv.security_version = 8;
    assert!(matches!(
        verify_generation_signature(&bad_sv, &vk_bytes),
        Err(BootError::InvalidSignature(_))
    ));

    // 5. Wrong verifying key rejected.
    assert!(matches!(
        verify_generation_signature(&signed, &wrong_vk),
        Err(BootError::InvalidSignature(_))
    ));

    // 6. Empty, short, and non-hex signatures rejected.
    for bad_sig in ["", "abcd", &"zz".repeat(64), &"00".repeat(63)] {
        let mut g = signed.clone();
        g.signature_hex = bad_sig.to_string();
        assert!(matches!(
            verify_generation_signature(&g, &vk_bytes),
            Err(BootError::InvalidSignature(_))
        ));
    }

    // 7. Malleable signature (S' = S + L, non-canonical scalar >= L) rejected by verify_strict.
    let mut sig_raw = [0u8; 64];
    for (i, slot) in sig_raw.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&signed.signature_hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    // Ed25519 group order L in little-endian.
    const L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(sig_raw[32 + i]) + u16::from(L_LE[i]) + carry;
        sig_raw[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L must not overflow 256 bits");
    let mut malleable = signed.clone();
    malleable.signature_hex = sig_raw.iter().map(|b| format!("{b:02x}")).collect();
    assert!(matches!(
        verify_generation_signature(&malleable, &vk_bytes),
        Err(BootError::InvalidSignature(_))
    ));

    // 8. Key hex parsing fails closed on wrong lengths and non-hex.
    assert!(matches!(
        parse_signing_key_hex("deadbeef"),
        Err(BootError::InvalidKey(_))
    ));
    assert!(matches!(
        parse_verifying_key_hex(&"gg".repeat(32)),
        Err(BootError::InvalidKey(_))
    ));
    let vk_hex: String = vk_bytes.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(parse_verifying_key_hex(&vk_hex).unwrap(), vk_bytes);
}

#[test]
fn red_team_security_version_downgrade_rejected_before_and_after_confirm() {
    let (dir, store) = temp_store("sv-downgrade");
    let sk = [0x33u8; 32];
    let vk = verifying_key_from_signing_key(&sk);

    let gen1 = sign_generation(&meta_sv("gen-1", 1, 5), &sk).unwrap();
    let state = store.init(Slot::A, gen1).expect("init sv=5");
    assert_eq!(state.min_security_version, 5);

    // Downgrade below initial floor (4 < 5) rejected by both stage_update and verify_and_stage_update.
    let downgrade_4 = sign_generation(&meta_sv("gen-old", 2, 4), &sk).unwrap();
    assert!(matches!(
        store.stage_update(downgrade_4.clone(), 1),
        Err(BootError::SecurityVersionDowngrade { min: 5, got: 4 })
    ));
    assert!(matches!(
        store.verify_and_stage_update(downgrade_4, 1, &vk),
        Err(BootError::SecurityVersionDowngrade { min: 5, got: 4 })
    ));

    // Equal security_version (5 == 5) is allowed.
    let same_5 = sign_generation(&meta_sv("gen-same", 2, 5), &sk).unwrap();
    let staged = store
        .verify_and_stage_update(same_5, 1, &vk)
        .expect("equal sv allowed");
    assert_eq!(staged.min_security_version, 5);
    store.rollback_pending().expect("rollback equal sv");

    // Stage higher security_version (10) — floor MUST NOT bump until confirm_boot!
    let gen_10 = sign_generation(&meta_sv("gen-10", 3, 10), &sk).unwrap();
    let staged_10 = store
        .verify_and_stage_update(gen_10, 1, &vk)
        .expect("stage sv=10");
    assert_eq!(staged_10.min_security_version, 5);

    // If trial crashes and rolls back, floor remains 5.
    let trial = store.select_verified_boot_slot(&vk).expect("trial sv=10");
    assert!(matches!(trial, BootDecision::Trial { slot: Slot::B, .. }));
    let rb = store
        .select_verified_boot_slot(&vk)
        .expect("auto rollback sv=10");
    assert!(matches!(
        rb,
        BootDecision::RolledBack {
            slot: Slot::A,
            failed_slot: Slot::B,
            ..
        }
    ));
    assert_eq!(store.load().unwrap().min_security_version, 5);

    // Stage sv=10 again, trial boot, and confirm -> floor advances to 10!
    let gen_10b = sign_generation(&meta_sv("gen-10b", 4, 10), &sk).unwrap();
    store
        .verify_and_stage_update(gen_10b, 1, &vk)
        .expect("re-stage sv=10");
    store.select_verified_boot_slot(&vk).expect("trial sv=10b");
    let confirmed = store.confirm_boot(Slot::B).expect("confirm sv=10b");
    assert_eq!(confirmed.min_security_version, 10);

    // Any attempt to stage sv < 10 (e.g. old validly-signed sv=5 or sv=9) MUST be rejected!
    let old_9 = sign_generation(&meta_sv("gen-9", 5, 9), &sk).unwrap();
    assert!(matches!(
        store.verify_and_stage_update(old_9, 1, &vk),
        Err(BootError::SecurityVersionDowngrade { min: 10, got: 9 })
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn red_team_corrupt_trial_signature_or_downgrade_auto_rolls_back_in_select_verified() {
    let (dir, store) = temp_store("verified-rollback");
    let sk = [0x44u8; 32];
    let vk = verifying_key_from_signing_key(&sk);

    let gen1 = sign_generation(&meta_sv("gen-1", 1, 5), &sk).unwrap();
    store.init(Slot::A, gen1.clone()).expect("init signed gen1");

    // Stage a gen2 whose signature is later corrupted on disk (or staged unsigned).
    let mut bad_trial = sign_generation(&meta_sv("gen-2-bad", 2, 6), &sk).unwrap();
    bad_trial.signature_hex = "00".repeat(64);
    store
        .stage_update(bad_trial, 2)
        .expect("raw stage_update allows unsigned");

    // select_verified_boot_slot MUST reject the bad Trial, auto-rollback to Slot A,
    // verify Slot A's signature, and persist the rollback!
    let decision = store
        .select_verified_boot_slot(&vk)
        .expect("must auto-rollback to verified active slot");
    assert_eq!(
        decision,
        BootDecision::RolledBack {
            slot: Slot::A,
            generation: gen1.clone(),
            failed_slot: Slot::B,
        }
    );
    let post = store.load().unwrap();
    assert_eq!(post.active_slot, Slot::A);
    assert_eq!(post.pending_slot, None);
    assert_eq!(post.remaining_tries, 0);
    assert_eq!(post.last_rollback_from, Some(Slot::B));
    assert_eq!(post.min_security_version, 5);

    // Also test on-disk tampering where a validly-signed old generation (sv=2 < min_sv=5) is
    // injected directly into pending slot B in boot_state.json.
    let old_signed = sign_generation(&meta_sv("gen-old-signed", 3, 2), &sk).unwrap();
    let mut tampered = store.load().unwrap();
    tampered.gen_b = Some(old_signed);
    tampered.pending_slot = Some(Slot::B);
    tampered.remaining_tries = 2;
    store.save_atomic(&tampered).unwrap();

    let decision2 = store
        .select_verified_boot_slot(&vk)
        .expect("must auto-rollback downgraded pending slot");
    assert_eq!(
        decision2,
        BootDecision::RolledBack {
            slot: Slot::A,
            generation: gen1,
            failed_slot: Slot::B,
        }
    );

    // If active slot itself is tampered on disk, select_verified_boot_slot MUST fail closed.
    let mut broken_active = store.load().unwrap();
    broken_active.gen_a.as_mut().unwrap().signature_hex = "ff".repeat(64);
    store.save_atomic(&broken_active).unwrap();
    assert!(matches!(
        store.select_verified_boot_slot(&vk),
        Err(BootError::InvalidSignature(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_sign_gen_and_verified_flow() {
    use std::process::Command;

    let (dir, store) = temp_store("cli-sign-gen");
    let bin = env!("CARGO_BIN_EXE_alembic-ab");
    let state = store.path().to_str().expect("utf8 path");

    let sk_hex = "55".repeat(32);
    let sk = parse_signing_key_hex(&sk_hex).unwrap();
    let vk = verifying_key_from_signing_key(&sk);
    let vk_hex: String = vk.iter().map(|b| format!("{b:02x}")).collect();

    let art1 = dir.join("gen1.img");
    let art2 = dir.join("gen2.img");
    fs::write(&art1, b"signed-gen-1-payload").unwrap();
    fs::write(&art2, b"signed-gen-2-payload").unwrap();

    let run = |args: &[&str]| {
        Command::new(bin)
            .args(args)
            .output()
            .expect("spawn alembic-ab")
    };

    // 0. pubkey derives the exact 64-char hex verifying key from --signing-key-hex.
    let pk_out = run(&["pubkey", "--signing-key-hex", &sk_hex]);
    assert!(pk_out.status.success(), "pubkey failed: {:?}", pk_out);
    assert_eq!(String::from_utf8_lossy(&pk_out.stdout).trim(), vk_hex);

    // 1. sign-gen using --file.
    let out = run(&[
        "sign-gen",
        "--id",
        "gen-1",
        "--file",
        art1.to_str().unwrap(),
        "--version",
        "1",
        "--security-version",
        "10",
        "--signing-key-hex",
        &sk_hex,
    ]);
    assert!(out.status.success(), "sign-gen failed: {:?}", out);
    let g1: GenerationMeta =
        serde_json::from_slice(&out.stdout).expect("sign-gen prints valid GenerationMeta JSON");
    assert_eq!(g1.security_version, 10);
    verify_generation_signature(&g1, &vk).expect("CLI-signed gen1 verifies");

    // 2. sign-gen using --sha256.
    let sha2 = sha256_bytes(b"signed-gen-2-payload");
    let out2 = run(&[
        "sign-gen",
        "--id",
        "gen-2",
        "--sha256",
        &sha2,
        "--version",
        "2",
        "--security-version",
        "12",
        "--signing-key-hex",
        &sk_hex,
    ]);
    assert!(
        out2.status.success(),
        "sign-gen --sha256 failed: {:?}",
        out2
    );
    let g2: GenerationMeta = serde_json::from_slice(&out2.stdout).unwrap();
    verify_generation_signature(&g2, &vk).expect("CLI-signed gen2 verifies");

    // 3. Init, verified stage, verified select via CLI.
    assert!(
        run(&[
            "init",
            "--state",
            state,
            "--slot",
            "a",
            "--id",
            &g1.id,
            "--version",
            "1",
            "--security-version",
            "10",
            "--sha256",
            &g1.image_sha256,
            "--signature-hex",
            &g1.signature_hex,
        ])
        .status
        .success()
    );

    assert!(
        run(&[
            "stage",
            "--state",
            state,
            "--id",
            &g2.id,
            "--version",
            "2",
            "--security-version",
            "12",
            "--file",
            art2.to_str().unwrap(),
            "--signature-hex",
            &g2.signature_hex,
            "--verifying-key-hex",
            &vk_hex,
        ])
        .status
        .success()
    );

    let sel = run(&["select", "--state", state, "--verifying-key-hex", &vk_hex]);
    assert!(sel.status.success(), "verified select failed: {:?}", sel);
    let dec: BootDecision =
        serde_json::from_slice(&sel.stdout).expect("parse verified select decision JSON");
    assert!(matches!(
        dec,
        BootDecision::Trial {
            slot: Slot::B,
            ref generation,
        } if generation.security_version == 12
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stale_zero_byte_lock_recovers_after_two_seconds() {
    let (dir, store) = temp_store("zero-byte-lock");
    let gen1 = meta("gen-1", 1);
    store.init(Slot::A, gen1.clone()).expect("init gen-1");

    let lock_path = dir.join("boot_state.json.lock");
    fs::write(&lock_path, b"").expect("write 0-byte lock");
    std::thread::sleep(std::time::Duration::from_millis(2100));

    let decision = store
        .select_boot_slot()
        .expect("0-byte stale lock must recover after 2s");
    assert_eq!(decision.slot(), Slot::A);
    assert!(!lock_path.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_signing_key_file_works_for_pubkey_and_sign_gen() {
    use std::process::Command;

    let (dir, _store) = temp_store("cli-key-file");
    let bin = env!("CARGO_BIN_EXE_alembic-ab");
    let sk_hex = "77".repeat(32);
    let key_file = dir.join("signing.key");
    fs::write(&key_file, format!("{sk_hex}\n")).unwrap();
    let art = dir.join("gen.img");
    fs::write(&art, b"key-file-signed-payload").unwrap();

    let sk = parse_signing_key_hex(&sk_hex).unwrap();
    let expected_vk: String = verifying_key_from_signing_key(&sk)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let pk_out = Command::new(bin)
        .args(["pubkey", "--signing-key-file", key_file.to_str().unwrap()])
        .output()
        .expect("spawn pubkey");
    assert!(pk_out.status.success(), "pubkey failed: {:?}", pk_out);
    assert_eq!(String::from_utf8_lossy(&pk_out.stdout).trim(), expected_vk);

    let sg_out = Command::new(bin)
        .args([
            "sign-gen",
            "--id",
            "gen-kf",
            "--version",
            "1",
            "--security-version",
            "2",
            "--file",
            art.to_str().unwrap(),
            "--signing-key-file",
            key_file.to_str().unwrap(),
        ])
        .output()
        .expect("spawn sign-gen");
    assert!(sg_out.status.success(), "sign-gen failed: {:?}", sg_out);
    let gen_meta: GenerationMeta = serde_json::from_slice(&sg_out.stdout).unwrap();
    verify_generation_signature(&gen_meta, &verifying_key_from_signing_key(&sk)).unwrap();

    let _ = fs::remove_dir_all(&dir);
}
