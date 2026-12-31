#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use alembic_control_api::{
    ClientRole, ControlRequest, ControlResponse, ControlResult, ControlServer, ErrorCode,
    MAX_REQUEST_BYTES, call_unix, current_euid, serve_unix_listener_for_role,
};
use alembic_gatekeeper::{
    EgressClass, Integrity, MountIntent, MountSpec, OverrideGrant, PipeSpec, SecretSpec,
    Sensitivity, ServiceSpec, WorkspaceReq, sign_override_grant,
};
use state_btrfs::{BranchIntent, DiffKind, DirCopyDriver, StateManager, VolumeMode};

const TRUSTED_OVERRIDE_SK: [u8; 32] = [0x42; 32];
const UNTRUSTED_OVERRIDE_SK: [u8; 32] = [0x99; 32];

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "alembic-control-api-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn current_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn override_pubkey_hex(sk: &[u8; 32]) -> String {
    let dummy = sign_override_grant(
        OverrideGrant {
            spec_hash: String::new(),
            target_egress: EgressClass::None,
            expires_at: 0,
            reason: String::new(),
            principal: String::new(),
            signer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        },
        sk,
    );
    dummy.signer_pubkey_hex
}

struct TestSockets {
    operator: PathBuf,
    planner: PathBuf,
}

fn spawn_test_servers(root: &Path, operator_uids: Vec<u32>, planner_uids: Vec<u32>) -> TestSockets {
    let state_root = root.join("state");
    let state = StateManager::open(&state_root, DirCopyDriver).unwrap();
    let server = Arc::new(ControlServer::with_uids(state, operator_uids, planner_uids));

    let op_sock = root.join("control.sock");
    let pl_sock = root.join("planner.sock");
    let op_listener = UnixListener::bind(&op_sock).unwrap();
    let pl_listener = UnixListener::bind(&pl_sock).unwrap();

    let op_srv = Arc::clone(&server);
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(op_listener, op_srv, ClientRole::Operator);
    });
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(pl_listener, server, ClientRole::Planner);
    });

    TestSockets {
        operator: op_sock,
        planner: pl_sock,
    }
}

fn spawn_default_servers(root: &Path) -> TestSockets {
    let uid = current_euid();
    spawn_test_servers(root, vec![uid], vec![uid])
}

fn send_raw_line(sock_path: &Path, raw: &[u8]) -> ControlResponse {
    let mut stream = UnixStream::connect(sock_path).unwrap();
    stream.write_all(raw).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(line.trim()).unwrap()
}

fn workspace_for_branch(
    volume: &str,
    branch_id: &str,
    intent: MountIntent,
    egress: EgressClass,
) -> WorkspaceReq {
    WorkspaceReq {
        id: format!("ws-{branch_id}"),
        integrity: Integrity::Untrusted,
        egress,
        mounts: vec![MountSpec {
            volume_id: volume.into(),
            intent,
            branch_id: Some(branch_id.into()),
        }],
        secrets: vec![],
    }
}

#[test]
fn operator_end_to_end_lifecycle_and_host_policy_ops() {
    let root = temp_dir("operator-e2e");
    let socks = spawn_default_servers(&root);

    // 1. Initial status shows empty volumes.
    match call_unix(&socks.operator, &ControlRequest::Status {}).unwrap() {
        ControlResponse::Ok {
            result:
                ControlResult::Status {
                    volumes,
                    snapshots,
                    branches,
                },
        } => {
            assert!(volumes.is_empty());
            assert!(snapshots.is_empty());
            assert!(branches.is_empty());
        }
        other => panic!("unexpected status: {other:?}"),
    }

    // 2. InitVolume defaults to Sensitive + Trusted and persists into HostPolicy.
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::InitVolume {
                name: "notes".into(),
                mode: VolumeMode::Branchable,
                sensitivity: Sensitivity::default(),
                integrity: Integrity::default(),
            },
        )
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::InitVolume { .. }
        }
    ));

    match call_unix(&socks.operator, &ControlRequest::GetHostPolicy {}).unwrap() {
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { policy },
        } => {
            assert_eq!(policy.volumes.len(), 1);
            assert_eq!(policy.volumes[0].id, "notes");
            assert_eq!(policy.volumes[0].sensitivity, Sensitivity::Sensitive);
            assert_eq!(policy.volumes[0].integrity, Integrity::Trusted);
        }
        other => panic!("unexpected GetHostPolicy: {other:?}"),
    }

    // 3. Operator policy management: UpsertSecret, UpsertService, AddPipe, Allow/Revoke policy, AddOverrideKey.
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::UpsertSecret {
                secret: SecretSpec {
                    id: "api-token".into()
                },
            },
        )
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { .. }
        }
    ));
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::UpsertService {
                service: ServiceSpec {
                    id: "indexer".into(),
                    integrity: Integrity::Trusted,
                    has_ingress: false,
                    egress: EgressClass::None,
                    mounts: vec![MountSpec {
                        volume_id: "notes".into(),
                        intent: MountIntent::Ro,
                        branch_id: None,
                    }],
                    secrets: vec![],
                },
            },
        )
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { .. }
        }
    ));
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::UpsertService {
                service: ServiceSpec {
                    id: "search-api".into(),
                    integrity: Integrity::Trusted,
                    has_ingress: false,
                    egress: EgressClass::None,
                    mounts: vec![],
                    secrets: vec![],
                },
            },
        )
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { .. }
        }
    ));
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::AddPipe {
                pipe: PipeSpec {
                    from: "indexer".into(),
                    to: "search-api".into(),
                },
            },
        )
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { .. }
        }
    ));

    // Restricted egress on Sensitive+Untrusted is denied until operator explicitly opts policy in.
    let restricted_ws = workspace_for_branch(
        "notes",
        "b-rest",
        MountIntent::BranchCommit,
        EgressClass::Restricted {
            policy_id: "docs-ro".into(),
        },
    );
    match call_unix(
        &socks.operator,
        &ControlRequest::CheckWorkspace {
            workspace: restricted_ws.clone(),
            override_grant: None,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::CheckWorkspace { admitted, .. },
        } => assert!(!admitted, "unapproved restricted policy must be denied"),
        other => panic!("unexpected CheckWorkspace: {other:?}"),
    }

    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::AllowRestrictedPolicy {
                policy_id: "docs-ro".into(),
            },
        )
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { .. }
        }
    ));
    match call_unix(
        &socks.operator,
        &ControlRequest::CheckWorkspace {
            workspace: restricted_ws.clone(),
            override_grant: None,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::CheckWorkspace { admitted, .. },
        } => assert!(admitted, "operator-approved restricted policy must admit"),
        other => panic!("unexpected CheckWorkspace: {other:?}"),
    }
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::RevokeRestrictedPolicy {
                policy_id: "docs-ro".into(),
            },
        )
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { .. }
        }
    ));

    // 4. AddOverrideKey + Ed25519 OverrideGrant workflow (expired & untrusted denied, valid admitted).
    let trusted_pk_hex = override_pubkey_hex(&TRUSTED_OVERRIDE_SK);
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::AddOverrideKey {
                pubkey_hex: trusted_pk_hex,
            },
        )
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { .. }
        }
    ));

    let exfil_ws = workspace_for_branch(
        "notes",
        "b-ovr",
        MountIntent::BranchCommit,
        EgressClass::Unrestricted,
    );
    let target_spec_hash = match call_unix(
        &socks.operator,
        &ControlRequest::CheckWorkspace {
            workspace: exfil_ws.clone(),
            override_grant: None,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result:
                ControlResult::CheckWorkspace {
                    admitted: false,
                    spec_hash,
                    ..
                },
        } => spec_hash,
        other => panic!("expected denied CheckWorkspace, got {other:?}"),
    };

    // Untrusted key override -> denied.
    let bad_key_grant = sign_override_grant(
        OverrideGrant {
            spec_hash: target_spec_hash.clone(),
            target_egress: EgressClass::Unrestricted,
            expires_at: current_epoch_s() + 300,
            reason: "untrusted signer".into(),
            principal: "mallory".into(),
            signer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        },
        &UNTRUSTED_OVERRIDE_SK,
    );
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::BranchVolume {
                volume: "notes".into(),
                branch_id: "b-ovr".into(),
                intent: BranchIntent::Commit,
                workspace: exfil_ws.clone(),
                override_grant: Some(bad_key_grant),
            },
        )
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));

    // Expired grant signed by trusted key -> denied (host clock wins).
    let expired_grant = sign_override_grant(
        OverrideGrant {
            spec_hash: target_spec_hash.clone(),
            target_egress: EgressClass::Unrestricted,
            expires_at: 100,
            reason: "expired".into(),
            principal: "adrian".into(),
            signer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        },
        &TRUSTED_OVERRIDE_SK,
    );
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::BranchVolume {
                volume: "notes".into(),
                branch_id: "b-ovr".into(),
                intent: BranchIntent::Commit,
                workspace: exfil_ws.clone(),
                override_grant: Some(expired_grant),
            },
        )
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));

    // Valid Ed25519 grant -> admitted!
    let valid_grant = sign_override_grant(
        OverrideGrant {
            spec_hash: target_spec_hash,
            target_egress: EgressClass::Unrestricted,
            expires_at: current_epoch_s() + 300,
            reason: "human approved debug".into(),
            principal: "adrian@tty".into(),
            signer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        },
        &TRUSTED_OVERRIDE_SK,
    );
    let branch_path = match call_unix(
        &socks.operator,
        &ControlRequest::BranchVolume {
            volume: "notes".into(),
            branch_id: "b-ovr".into(),
            intent: BranchIntent::Commit,
            workspace: exfil_ws,
            override_grant: Some(valid_grant),
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::BranchVolume { path, .. },
        } => PathBuf::from(path),
        other => panic!("expected admitted BranchVolume with valid override, got {other:?}"),
    };
    fs::write(branch_path.join("hello.txt"), "from-control-api\n").unwrap();

    match call_unix(
        &socks.operator,
        &ControlRequest::DiffBranch {
            volume: "notes".into(),
            branch_id: "b-ovr".into(),
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::DiffBranch { entries, .. },
        } => {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].path, "hello.txt");
            assert_eq!(entries[0].kind, DiffKind::Added);
        }
        other => panic!("unexpected DiffBranch: {other:?}"),
    }

    match call_unix(
        &socks.operator,
        &ControlRequest::CommitBranch {
            volume: "notes".into(),
            branch_id: "b-ovr".into(),
            declassify: false,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result:
                ControlResult::CommitBranch {
                    snapshot, tainted, ..
                },
        } => {
            assert!(!snapshot.is_empty());
            assert!(
                tainted,
                "untrusted branch commit without declassify must report tainted=true"
            );
        }
        other => panic!("unexpected CommitBranch: {other:?}"),
    }

    // 5. Operator SetVolumeLabels to Public allows unrestricted egress without override.
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::SetVolumeLabels {
                name: "notes".into(),
                sensitivity: Sensitivity::Public,
                integrity: Integrity::Trusted,
            },
        )
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { .. }
        }
    ));
    match call_unix(
        &socks.operator,
        &ControlRequest::CheckWorkspace {
            workspace: workspace_for_branch(
                "notes",
                "b-pub",
                MountIntent::ForkDiscard,
                EgressClass::Unrestricted,
            ),
            override_grant: None,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::CheckWorkspace { admitted, .. },
        } => assert!(
            admitted,
            "public volume fork_discard with unrestricted egress should admit"
        ),
        other => panic!("unexpected CheckWorkspace: {other:?}"),
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn planner_role_is_strictly_sandboxed_and_cannot_tamper_policy_or_commit() {
    let root = temp_dir("planner-redteam");
    let socks = spawn_default_servers(&root);

    // Operator initializes a Sensitive + Trusted branchable volume.
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::InitVolume {
                name: "vault".into(),
                mode: VolumeMode::Branchable,
                sensitivity: Sensitivity::Sensitive,
                integrity: Integrity::Trusted,
            },
        )
        .unwrap(),
        ControlResponse::Ok { .. }
    ));

    // Every operator-only op MUST return Unauthorized on the Planner socket.
    let forbidden_ops: Vec<ControlRequest> = vec![
        ControlRequest::GetHostPolicy {},
        ControlRequest::InitVolume {
            name: "evil".into(),
            mode: VolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Trusted,
        },
        ControlRequest::SetVolumeLabels {
            name: "vault".into(),
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Trusted,
        },
        ControlRequest::AllowRestrictedPolicy {
            policy_id: "exfil-tunnel".into(),
        },
        ControlRequest::RevokeRestrictedPolicy {
            policy_id: "exfil-tunnel".into(),
        },
        ControlRequest::AddOverrideKey {
            pubkey_hex: override_pubkey_hex(&UNTRUSTED_OVERRIDE_SK),
        },
        ControlRequest::UpsertService {
            service: ServiceSpec {
                id: "rogue".into(),
                integrity: Integrity::Trusted,
                has_ingress: false,
                egress: EgressClass::Unrestricted,
                mounts: vec![],
                secrets: vec![],
            },
        },
        ControlRequest::AddPipe {
            pipe: PipeSpec {
                from: "a".into(),
                to: "b".into(),
            },
        },
        ControlRequest::UpsertSecret {
            secret: SecretSpec {
                id: "leaked".into(),
            },
        },
        ControlRequest::CommitBranch {
            volume: "vault".into(),
            branch_id: "b1".into(),
            declassify: false,
        },
        ControlRequest::RewindVolume {
            volume: "vault".into(),
            snapshot: "vault-s0".into(),
        },
    ];

    for op in forbidden_ops {
        let resp = call_unix(&socks.planner, &op).unwrap();
        assert!(
            matches!(
                resp,
                ControlResponse::Error {
                    code: ErrorCode::Unauthorized,
                    ..
                }
            ),
            "Planner MUST get Unauthorized for {op:?}, got {resp:?}"
        );
    }

    // Planner attempting Restricted egress on Sensitive + Untrusted fails PolicyDenied (and CheckWorkspace denies).
    let restricted_ws = workspace_for_branch(
        "vault",
        "b-exfil",
        MountIntent::BranchCommit,
        EgressClass::Restricted {
            policy_id: "exfil-tunnel".into(),
        },
    );
    match call_unix(
        &socks.planner,
        &ControlRequest::CheckWorkspace {
            workspace: restricted_ws.clone(),
            override_grant: None,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::CheckWorkspace { admitted, .. },
        } => assert!(
            !admitted,
            "Restricted egress on Sensitive+Untrusted must deny"
        ),
        other => panic!("unexpected CheckWorkspace: {other:?}"),
    }
    assert!(matches!(
        call_unix(
            &socks.planner,
            &ControlRequest::BranchVolume {
                volume: "vault".into(),
                branch_id: "b-exfil".into(),
                intent: BranchIntent::Commit,
                workspace: restricted_ws,
                override_grant: None,
            },
        )
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));

    // Planner trying to smuggle host-policy fields (`volumes`, `allowed_restricted_tainted_policies`) -> InvalidJson.
    for smuggled in [
        br#"{"op":"check_workspace","volumes":[{"id":"vault","mode":"branchable","sensitivity":"public","integrity":"trusted"}],"workspace":{"id":"ws","egress":{"kind":"unrestricted"}}}"#
            .as_slice(),
        br#"{"op":"check_workspace","allowed_restricted_tainted_policies":["exfil-tunnel"],"workspace":{"id":"ws","egress":{"kind":"restricted","policy_id":"exfil-tunnel"}}}"#
            .as_slice(),
        br#"{"op":"branch_volume","volume":"vault","branch_id":"b1","intent":"commit","spec":null}"#
            .as_slice(),
        br#"{"op":"branch_volume","volume":"vault","branch_id":"b1","intent":"commit"}"#
            .as_slice(),
        br#"{"op":"check_spec","spec":{"workspace":{"id":"ws"}}}"#.as_slice(),
    ] {
        let resp = send_raw_line(&socks.planner, smuggled);
        assert!(
            matches!(
                resp,
                ControlResponse::Error {
                    code: ErrorCode::InvalidJson,
                    ..
                }
            ),
            "smuggled/legacy payload must fail InvalidJson, got {resp:?}"
        );
    }

    // Planner CAN execute Status, compliant BranchVolume, DiffBranch, and DiscardBranch.
    assert!(matches!(
        call_unix(&socks.planner, &ControlRequest::Status {}).unwrap(),
        ControlResponse::Ok {
            result: ControlResult::Status { .. }
        }
    ));
    let safe_ws = workspace_for_branch(
        "vault",
        "b-safe",
        MountIntent::ForkDiscard,
        EgressClass::None,
    );
    let br_path = match call_unix(
        &socks.planner,
        &ControlRequest::BranchVolume {
            volume: "vault".into(),
            branch_id: "b-safe".into(),
            intent: BranchIntent::Discard,
            workspace: safe_ws,
            override_grant: None,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::BranchVolume { path, .. },
        } => PathBuf::from(path),
        other => panic!("Planner compliant BranchVolume failed: {other:?}"),
    };
    fs::write(br_path.join("draft.txt"), "speculative").unwrap();
    assert!(matches!(
        call_unix(
            &socks.planner,
            &ControlRequest::DiffBranch {
                volume: "vault".into(),
                branch_id: "b-safe".into(),
            },
        )
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::DiffBranch { entries, .. }
        } if entries.len() == 1
    ));
    // Planner STILL cannot commit the branch it just created.
    assert!(matches!(
        call_unix(
            &socks.planner,
            &ControlRequest::CommitBranch {
                volume: "vault".into(),
                branch_id: "b-safe".into(),
                declassify: false,
            },
        )
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
    assert!(matches!(
        call_unix(
            &socks.planner,
            &ControlRequest::DiscardBranch {
                branch_id: "b-safe".into(),
            },
        )
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::DiscardBranch { .. }
        }
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn peer_cred_uid_allowlists_are_enforced_independently_per_role_socket() {
    let root = temp_dir("peer-cred-roles");
    let me = current_euid();
    let other_uid = me.wrapping_add(1);
    // Allow current UID on Planner ONLY, disallow on Operator.
    let socks = spawn_test_servers(&root, vec![other_uid], vec![me]);

    // Operator socket rejects immediately without reading request bytes.
    {
        let stream = UnixStream::connect(&socks.operator).unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0);
        let resp: ControlResponse = serde_json::from_str(line.trim()).unwrap();
        assert!(matches!(
            resp,
            ControlResponse::Error {
                code: ErrorCode::Unauthorized,
                ..
            }
        ));
        line.clear();
        assert_eq!(reader.read_line(&mut line).unwrap(), 0);
    }

    // Planner socket accepts our UID for Status.
    assert!(matches!(
        call_unix(&socks.planner, &ControlRequest::Status {}).unwrap(),
        ControlResponse::Ok {
            result: ControlResult::Status { .. }
        }
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rejects_oversized_frames_unknown_fields_and_live_lease_conflicts() {
    let root = temp_dir("framing-and-leases");
    let socks = spawn_default_servers(&root);

    // 1. Oversized frame (> 64 KiB) with and without trailing newline.
    let mut huge = Vec::with_capacity(MAX_REQUEST_BYTES + 256);
    huge.extend_from_slice(br#"{"op":"init_volume","mode":"exclusive","name":""#);
    huge.resize(MAX_REQUEST_BYTES + 128, b'a');
    huge.extend_from_slice(br#""}"#);
    assert!(matches!(
        send_raw_line(&socks.operator, &huge),
        ControlResponse::Error {
            code: ErrorCode::RequestTooLarge,
            ..
        }
    ));
    {
        let mut stream = UnixStream::connect(&socks.operator).unwrap();
        stream
            .write_all(&vec![b'x'; MAX_REQUEST_BYTES + 64])
            .unwrap();
        stream.flush().unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let resp: ControlResponse = serde_json::from_str(line.trim()).unwrap();
        assert!(matches!(
            resp,
            ControlResponse::Error {
                code: ErrorCode::RequestTooLarge,
                ..
            }
        ));
    }

    // 2. Exclusive volume: Commit denied; two concurrent Maint branches caught via live leases.
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::InitVolume {
                name: "db".into(),
                mode: VolumeMode::Exclusive,
                sensitivity: Sensitivity::Sensitive,
                integrity: Integrity::Trusted,
            },
        )
        .unwrap(),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::BranchVolume {
                volume: "db".into(),
                branch_id: "bad-commit".into(),
                intent: BranchIntent::Commit,
                workspace: workspace_for_branch(
                    "db",
                    "bad-commit",
                    MountIntent::BranchCommit,
                    EgressClass::None,
                ),
                override_grant: None,
            },
        )
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));
    // Mount mismatch (branch_id in workspace != requested branch_id) -> PolicyDenied.
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::BranchVolume {
                volume: "db".into(),
                branch_id: "m1".into(),
                intent: BranchIntent::Maint,
                workspace: workspace_for_branch(
                    "db",
                    "other-id",
                    MountIntent::ExclusiveMaintenance,
                    EgressClass::None,
                ),
                override_grant: None,
            },
        )
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));
    // First Maint succeeds; second concurrent Maint is denied by live lease hydration.
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::BranchVolume {
                volume: "db".into(),
                branch_id: "m1".into(),
                intent: BranchIntent::Maint,
                workspace: workspace_for_branch(
                    "db",
                    "m1",
                    MountIntent::ExclusiveMaintenance,
                    EgressClass::None,
                ),
                override_grant: None,
            },
        )
        .unwrap(),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::BranchVolume {
                volume: "db".into(),
                branch_id: "m2".into(),
                intent: BranchIntent::Maint,
                workspace: workspace_for_branch(
                    "db",
                    "m2",
                    MountIntent::ExclusiveMaintenance,
                    EgressClass::None,
                ),
                override_grant: None,
            },
        )
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));

    // 3. ControlResponse enforces deny_unknown_fields.
    assert!(
        serde_json::from_str::<ControlResponse>(
            r#"{"status":"error","code":"invalid_json","message":"x","extra":1}"#
        )
        .is_err()
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn commit_branch_preserves_taint_or_declassifies_and_rewind_volume_enforces_roles() {
    let root = temp_dir("taint-and-rewind");
    let socks = spawn_default_servers(&root);

    // 1. Initialize two Sensitive + Trusted branchable volumes: `v-taint` and `v-declass`.
    for name in ["v-taint", "v-declass"] {
        assert!(matches!(
            call_unix(
                &socks.operator,
                &ControlRequest::InitVolume {
                    name: name.into(),
                    mode: VolumeMode::Branchable,
                    sensitivity: Sensitivity::Sensitive,
                    integrity: Integrity::Trusted,
                },
            )
            .unwrap(),
            ControlResponse::Ok {
                result: ControlResult::InitVolume { .. }
            }
        ));
    }

    // 2. Untrusted workspace branch commit WITHOUT declassify marks `v-taint` as Integrity::Untrusted (`tainted: true`).
    let br_taint = match call_unix(
        &socks.operator,
        &ControlRequest::BranchVolume {
            volume: "v-taint".into(),
            branch_id: "b-untrusted".into(),
            intent: BranchIntent::Commit,
            workspace: workspace_for_branch(
                "v-taint",
                "b-untrusted",
                MountIntent::BranchCommit,
                EgressClass::None,
            ),
            override_grant: None,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::BranchVolume { path, .. },
        } => PathBuf::from(path),
        other => panic!("unexpected BranchVolume: {other:?}"),
    };
    fs::write(br_taint.join("output.txt"), "untrusted-agent-output\n").unwrap();

    let committed_snap = match call_unix(
        &socks.operator,
        &ControlRequest::CommitBranch {
            volume: "v-taint".into(),
            branch_id: "b-untrusted".into(),
            declassify: false,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result:
                ControlResult::CommitBranch {
                    snapshot, tainted, ..
                },
        } => {
            assert!(tainted, "untrusted branch commit must preserve taint");
            snapshot
        }
        other => panic!("unexpected CommitBranch: {other:?}"),
    };

    // HostPolicy must now reflect Integrity::Untrusted (while keeping Sensitivity::Sensitive).
    match call_unix(&socks.operator, &ControlRequest::GetHostPolicy {}).unwrap() {
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { policy },
        } => {
            let v = policy.volumes.iter().find(|v| v.id == "v-taint").unwrap();
            assert_eq!(v.sensitivity, Sensitivity::Sensitive);
            assert_eq!(v.integrity, Integrity::Untrusted);
        }
        other => panic!("unexpected GetHostPolicy: {other:?}"),
    }

    // 3. Untrusted workspace branch commit WITH explicit Operator `declassify: true` preserves Integrity::Trusted (`tainted: false`).
    let br_declass = match call_unix(
        &socks.operator,
        &ControlRequest::BranchVolume {
            volume: "v-declass".into(),
            branch_id: "b-declass".into(),
            intent: BranchIntent::Commit,
            workspace: workspace_for_branch(
                "v-declass",
                "b-declass",
                MountIntent::BranchCommit,
                EgressClass::None,
            ),
            override_grant: None,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::BranchVolume { path, .. },
        } => PathBuf::from(path),
        other => panic!("unexpected BranchVolume: {other:?}"),
    };
    fs::write(br_declass.join("reviewed.txt"), "human-reviewed\n").unwrap();

    match call_unix(
        &socks.operator,
        &ControlRequest::CommitBranch {
            volume: "v-declass".into(),
            branch_id: "b-declass".into(),
            declassify: true,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::CommitBranch { tainted, .. },
        } => {
            assert!(!tainted, "declassify=true must return tainted=false");
        }
        other => panic!("unexpected CommitBranch: {other:?}"),
    }

    match call_unix(&socks.operator, &ControlRequest::GetHostPolicy {}).unwrap() {
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { policy },
        } => {
            let v = policy.volumes.iter().find(|v| v.id == "v-declass").unwrap();
            assert_eq!(v.sensitivity, Sensitivity::Sensitive);
            assert_eq!(v.integrity, Integrity::Trusted);
        }
        other => panic!("unexpected GetHostPolicy: {other:?}"),
    }

    // 4. RewindVolume: Planner gets Unauthorized, Operator succeeds and rewinds HEAD to `v-taint-s0`.
    assert!(matches!(
        call_unix(
            &socks.planner,
            &ControlRequest::RewindVolume {
                volume: "v-taint".into(),
                snapshot: "v-taint-s0".into(),
            },
        )
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));

    match call_unix(
        &socks.operator,
        &ControlRequest::RewindVolume {
            volume: "v-taint".into(),
            snapshot: "v-taint-s0".into(),
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::RewindVolume { volume },
        } => {
            assert_eq!(volume.name, "v-taint");
            assert_eq!(volume.head, "v-taint-s0");
        }
        other => panic!("unexpected RewindVolume: {other:?}"),
    }

    // Confirm HEAD is now `v-taint-s0` and can be rewound forward again to `committed_snap`.
    match call_unix(
        &socks.operator,
        &ControlRequest::RewindVolume {
            volume: "v-taint".into(),
            snapshot: committed_snap.clone(),
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::RewindVolume { volume },
        } => assert_eq!(volume.head, committed_snap),
        other => panic!("unexpected RewindVolume forward: {other:?}"),
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn red_team_planner_forced_untrusted_propagated_taint_branch_ownership_and_rewind_taint() {
    let root = temp_dir("l1-panel-redteam");
    let socks = spawn_default_servers(&root);

    // Operator creates Sensitive+Trusted `clean` and Public+Untrusted `dirty`.
    for (name, sens, integ) in [
        ("clean", Sensitivity::Sensitive, Integrity::Trusted),
        ("dirty", Sensitivity::Public, Integrity::Untrusted),
    ] {
        assert!(matches!(
            call_unix(
                &socks.operator,
                &ControlRequest::InitVolume {
                    name: name.into(),
                    mode: VolumeMode::Branchable,
                    sensitivity: sens,
                    integrity: integ,
                },
            )
            .unwrap(),
            ControlResponse::Ok { .. }
        ));
    }

    // 1. Planner sends `integrity: Trusted` (and also omits integrity) with Unrestricted egress on
    //    Sensitive `clean` -> MUST be forced Untrusted and DENIED by Gatekeeper!
    let spoofed_ws = WorkspaceReq {
        id: "ws-spoof".into(),
        integrity: Integrity::Trusted,
        egress: EgressClass::Unrestricted,
        mounts: vec![MountSpec {
            volume_id: "clean".into(),
            intent: MountIntent::BranchCommit,
            branch_id: Some("b-spoof".into()),
        }],
        secrets: vec![],
    };
    match call_unix(
        &socks.planner,
        &ControlRequest::CheckWorkspace {
            workspace: spoofed_ws.clone(),
            override_grant: None,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::CheckWorkspace { admitted, .. },
        } => assert!(
            !admitted,
            "Planner claiming Trusted with Unrestricted egress on Sensitive vol must be denied"
        ),
        other => panic!("unexpected CheckWorkspace: {other:?}"),
    }
    assert!(matches!(
        call_unix(
            &socks.planner,
            &ControlRequest::BranchVolume {
                volume: "clean".into(),
                branch_id: "b-spoof".into(),
                intent: BranchIntent::Commit,
                workspace: spoofed_ws,
                override_grant: None,
            },
        )
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));

    // Omitted integrity in raw JSON on Planner socket also defaults to Untrusted and is denied.
    let omitted_resp = send_raw_line(
        &socks.planner,
        br#"{"op":"check_workspace","workspace":{"id":"ws-omit","egress":{"kind":"unrestricted"},"mounts":[{"volume_id":"clean","intent":"ro"}]}}"#,
    );
    assert!(matches!(
        omitted_resp,
        ControlResponse::Ok {
            result: ControlResult::CheckWorkspace {
                admitted: false,
                ..
            }
        }
    ));

    // 2. Cross-volume propagated taint: Operator declares workspace `Trusted`, mounts `dirty`
    //    (Untrusted) RO and `clean` (Trusted) BranchCommit -> branch & commit MUST be tainted!
    let prop_ws = WorkspaceReq {
        id: "ws-prop".into(),
        integrity: Integrity::Trusted,
        egress: EgressClass::None,
        mounts: vec![
            MountSpec {
                volume_id: "dirty".into(),
                intent: MountIntent::Ro,
                branch_id: None,
            },
            MountSpec {
                volume_id: "clean".into(),
                intent: MountIntent::BranchCommit,
                branch_id: Some("b-prop".into()),
            },
        ],
        secrets: vec![],
    };
    let prop_path = match call_unix(
        &socks.operator,
        &ControlRequest::BranchVolume {
            volume: "clean".into(),
            branch_id: "b-prop".into(),
            intent: BranchIntent::Commit,
            workspace: prop_ws,
            override_grant: None,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result: ControlResult::BranchVolume { path, .. },
        } => PathBuf::from(path),
        other => panic!("unexpected BranchVolume: {other:?}"),
    };
    fs::write(prop_path.join("prop.txt"), b"from-dirty").unwrap();

    // 3. Planner MUST be denied DiffBranch, DiscardBranch, AttachBranch, and DetachBranch on Operator branch!
    for forbidden in [
        ControlRequest::DiffBranch {
            volume: "clean".into(),
            branch_id: "b-prop".into(),
        },
        ControlRequest::DiscardBranch {
            branch_id: "b-prop".into(),
        },
        ControlRequest::AttachBranch {
            branch_id: "b-prop".into(),
            pid: std::process::id(),
        },
        ControlRequest::DetachBranch {
            branch_id: "b-prop".into(),
        },
    ] {
        assert!(
            matches!(
                call_unix(&socks.planner, &forbidden).unwrap(),
                ControlResponse::Error {
                    code: ErrorCode::Unauthorized,
                    ..
                }
            ),
            "Planner must get Unauthorized for {forbidden:?}"
        );
    }

    // Operator AttachBranch blocks CommitBranch until DetachBranch.
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::AttachBranch {
                branch_id: "b-prop".into(),
                pid: std::process::id(),
            },
        )
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::AttachBranch { .. }
        }
    ));
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::CommitBranch {
                volume: "clean".into(),
                branch_id: "b-prop".into(),
                declassify: false,
            },
        )
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::StateError,
            ..
        }
    ));
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::DetachBranch {
                branch_id: "b-prop".into(),
            },
        )
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::DetachBranch { .. }
        }
    ));

    // Commit propagated-taint branch: must report tainted=true and mark `clean` Untrusted.
    let tainted_snap = match call_unix(
        &socks.operator,
        &ControlRequest::CommitBranch {
            volume: "clean".into(),
            branch_id: "b-prop".into(),
            declassify: false,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok {
            result:
                ControlResult::CommitBranch {
                    snapshot, tainted, ..
                },
        } => {
            assert!(tainted, "propagated taint must mark commit tainted=true");
            snapshot
        }
        other => panic!("unexpected CommitBranch: {other:?}"),
    };

    // 4. Operator manually restores `clean` to Trusted while HEAD is at `clean-s0`, then rewinds
    //    back onto `tainted_snap` -> HostPolicy MUST automatically flip back to Untrusted!
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::RewindVolume {
                volume: "clean".into(),
                snapshot: "clean-s0".into(),
            },
        )
        .unwrap(),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::SetVolumeLabels {
                name: "clean".into(),
                sensitivity: Sensitivity::Sensitive,
                integrity: Integrity::Trusted,
            },
        )
        .unwrap(),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        call_unix(
            &socks.operator,
            &ControlRequest::RewindVolume {
                volume: "clean".into(),
                snapshot: tainted_snap,
            },
        )
        .unwrap(),
        ControlResponse::Ok { .. }
    ));
    match call_unix(&socks.operator, &ControlRequest::GetHostPolicy {}).unwrap() {
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { policy },
        } => {
            let v = policy.volumes.iter().find(|v| v.id == "clean").unwrap();
            assert_eq!(
                v.integrity,
                Integrity::Untrusted,
                "rewinding to a tainted snapshot must mark volume Untrusted"
            );
        }
        other => panic!("unexpected GetHostPolicy: {other:?}"),
    }

    // 5. Missing-policy auto-reconciliation seeds orphaned volumes with Sensitive + Untrusted.
    let orphan_dir = root.join("orphan-state");
    let mut orphan_state = StateManager::open(&orphan_dir, DirCopyDriver).unwrap();
    orphan_state
        .init_volume("legacy", VolumeMode::Branchable)
        .unwrap();
    let orphan_server = ControlServer::new(orphan_state);
    assert_eq!(orphan_server.reconcile_policy().unwrap(), 1);
    match orphan_server.handle_request(ControlRequest::GetHostPolicy {}) {
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { policy },
        } => {
            let v = policy.volumes.iter().find(|v| v.id == "legacy").unwrap();
            assert_eq!(v.sensitivity, Sensitivity::Sensitive);
            assert_eq!(v.integrity, Integrity::Untrusted);
        }
        other => panic!("unexpected reconciled HostPolicy: {other:?}"),
    }

    // InitVolume with invalid name never leaves a policy entry behind.
    assert!(matches!(
        orphan_server.handle_request(ControlRequest::InitVolume {
            name: "../bad".into(),
            mode: VolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Trusted,
        }),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));

    // InitVolume on existing volume preserves its existing HostPolicy labels (does not overwrite).
    assert!(matches!(
        orphan_server.handle_request(ControlRequest::InitVolume {
            name: "legacy".into(),
            mode: VolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Trusted,
        }),
        ControlResponse::Error {
            code: ErrorCode::StateError,
            ..
        }
    ));
    match orphan_server.handle_request(ControlRequest::GetHostPolicy {}) {
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { policy },
        } => {
            let v = policy.volumes.iter().find(|v| v.id == "legacy").unwrap();
            assert_eq!(v.sensitivity, Sensitivity::Sensitive);
            assert_eq!(v.integrity, Integrity::Untrusted);
        }
        other => panic!("unexpected HostPolicy after duplicate InitVolume: {other:?}"),
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn run_workspace_planner_caps_rate_limit_and_session_taint_block_covert_bridges() {
    use alembic_control_api::{
        EgressTarget, WorkspaceExecOutcome, WorkspaceExecRequest, WorkspaceExecutor,
    };
    use std::time::Duration;

    struct TestExecutor;
    impl WorkspaceExecutor for TestExecutor {
        fn execute(
            &self,
            req: &WorkspaceExecRequest,
        ) -> Result<WorkspaceExecOutcome, alembic_control_api::BackendError> {
            if req.command.first().map(String::as_str) == Some("fail") {
                return Err(alembic_control_api::BackendError::Internal("boom".into()));
            }
            if req.command.first().map(String::as_str) == Some("egress-fail") {
                return Err(alembic_control_api::BackendError::PolicyDenied(
                    "restricted egress missing allowlist (fail closed)".into(),
                ));
            }
            fs::write(req.branch_path.join("out.txt"), b"hello")
                .map_err(|e| alembic_control_api::BackendError::Internal(e.to_string()))?;
            Ok(WorkspaceExecOutcome {
                exit_code: 0,
                output: "secret-snippet".into(),
            })
        }
    }

    let root = temp_dir("planner-hardening");
    let state_root = root.join("state");
    let state = StateManager::open(&state_root, DirCopyDriver).unwrap();
    let server = ControlServer::new(state)
        .with_executor(Arc::new(TestExecutor))
        .with_planner_limits(2, 10, Duration::from_secs(60));

    for (name, sens) in [
        ("priv", Sensitivity::Sensitive),
        ("pub", Sensitivity::Public),
    ] {
        assert!(matches!(
            server.handle_request(ControlRequest::InitVolume {
                name: name.into(),
                mode: VolumeMode::Branchable,
                sensitivity: sens,
                integrity: Integrity::Trusted,
            }),
            ControlResponse::Ok { .. }
        ));
    }

    let ws_for = |id: &str, vol: &str, branch: &str, intent: MountIntent, egress: EgressClass| {
        WorkspaceReq {
            id: id.into(),
            integrity: Integrity::Untrusted,
            egress,
            mounts: vec![MountSpec {
                volume_id: vol.into(),
                intent,
                branch_id: Some(branch.into()),
            }],
            secrets: vec![],
        }
    };

    // 1. Planner cannot pass operator-only egress_allow or rootfs.
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            1001,
            ControlRequest::RunWorkspace {
                volume: "pub".into(),
                branch_id: "bp-op-only".into(),
                intent: BranchIntent::Commit,
                workspace: ws_for(
                    "ws-op-only",
                    "pub",
                    "bp-op-only",
                    MountIntent::BranchCommit,
                    EgressClass::None,
                ),
                override_grant: None,
                rootfs: None,
                egress_allow: vec![EgressTarget {
                    host: "example.com".into(),
                    port: 443,
                    allow_connect: true,
                }],
                command: vec!["ok".into()],
                timeout_secs: Some(5),
                stream: false,
            },
        ),
        ControlResponse::Error {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            1001,
            ControlRequest::RunWorkspace {
                volume: "pub".into(),
                branch_id: "bp-rootfs".into(),
                intent: BranchIntent::Commit,
                workspace: ws_for(
                    "ws-rootfs",
                    "pub",
                    "bp-rootfs",
                    MountIntent::BranchCommit,
                    EgressClass::None,
                ),
                override_grant: None,
                rootfs: Some("/tmp/bad".into()),
                egress_allow: vec![],
                command: vec!["ok".into()],
                timeout_secs: Some(5),
                stream: false,
            },
        ),
        ControlResponse::Error {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));

    // 2. Operator RunWorkspace happy path + ForkDiscard auto-cleanup + failure cleanup.
    match server.handle_request(ControlRequest::RunWorkspace {
        volume: "pub".into(),
        branch_id: "op-discard".into(),
        intent: BranchIntent::Discard,
        workspace: ws_for(
            "ws-op-d",
            "pub",
            "op-discard",
            MountIntent::ForkDiscard,
            EgressClass::None,
        ),
        override_grant: None,
        rootfs: None,
        egress_allow: vec![],
        command: vec!["ok".into()],
        timeout_secs: Some(5),
        stream: false,
    }) {
        ControlResponse::Ok {
            result: ControlResult::RunWorkspace {
                exit_code, diff, ..
            },
        } => {
            assert_eq!(exit_code, 0);
            assert_eq!(diff.len(), 1);
        }
        other => panic!("unexpected RunWorkspace Discard: {other:?}"),
    }
    assert!(matches!(
        server.handle_request(ControlRequest::RunWorkspace {
            volume: "pub".into(),
            branch_id: "op-fail".into(),
            intent: BranchIntent::Commit,
            workspace: ws_for(
                "ws-op-f",
                "pub",
                "op-fail",
                MountIntent::BranchCommit,
                EgressClass::None,
            ),
            override_grant: None,
            rootfs: None,
            egress_allow: vec![],
            command: vec!["fail".into()],
            timeout_secs: Some(5),
            stream: false,
        }),
        ControlResponse::Error {
            code: ErrorCode::Internal,
            ..
        }
    ));
    assert!(matches!(
        server.handle_request(ControlRequest::RunWorkspace {
            volume: "pub".into(),
            branch_id: "op-efail".into(),
            intent: BranchIntent::Commit,
            workspace: ws_for(
                "ws-op-ef",
                "pub",
                "op-efail",
                MountIntent::BranchCommit,
                EgressClass::None,
            ),
            override_grant: None,
            rootfs: None,
            egress_allow: vec![],
            command: vec!["egress-fail".into()],
            timeout_secs: Some(5),
            stream: false,
        }),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));

    // 3. Planner active branch cap (limit = 2).
    for bid in ["pl-b1", "pl-b2"] {
        assert!(matches!(
            server.handle_request_as_peer(
                ClientRole::Planner,
                2001,
                ControlRequest::BranchVolume {
                    volume: "pub".into(),
                    branch_id: bid.into(),
                    intent: BranchIntent::Commit,
                    workspace: ws_for(
                        &format!("ws-{bid}"),
                        "pub",
                        bid,
                        MountIntent::BranchCommit,
                        EgressClass::None,
                    ),
                    override_grant: None,
                },
            ),
            ControlResponse::Ok { .. }
        ));
    }
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            2001,
            ControlRequest::BranchVolume {
                volume: "pub".into(),
                branch_id: "pl-b3".into(),
                intent: BranchIntent::Commit,
                workspace: ws_for(
                    "ws-pl-b3",
                    "pub",
                    "pl-b3",
                    MountIntent::BranchCommit,
                    EgressClass::None,
                ),
                override_grant: None,
            },
        ),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            message,
            ..
        } if message.contains("branch cap")
    ));
    for bid in ["pl-b1", "pl-b2"] {
        assert!(matches!(
            server.handle_request_as_peer(
                ClientRole::Planner,
                2001,
                ControlRequest::DiscardBranch {
                    branch_id: bid.into(),
                },
            ),
            ControlResponse::Ok { .. }
        ));
    }

    // 4. Covert planner-bridge taint via RunWorkspace on Sensitive volume.
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            3001,
            ControlRequest::RunWorkspace {
                volume: "priv".into(),
                branch_id: "pl-sens".into(),
                intent: BranchIntent::Discard,
                workspace: ws_for(
                    "ws-pl-sens",
                    "priv",
                    "pl-sens",
                    MountIntent::ForkDiscard,
                    EgressClass::None,
                ),
                override_grant: None,
                rootfs: None,
                egress_allow: vec![],
                command: vec!["ok".into()],
                timeout_secs: Some(5),
                stream: false,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            3001,
            ControlRequest::BranchVolume {
                volume: "pub".into(),
                branch_id: "pl-exfil".into(),
                intent: BranchIntent::Commit,
                workspace: ws_for(
                    "ws-pl-exfil",
                    "pub",
                    "pl-exfil",
                    MountIntent::BranchCommit,
                    EgressClass::Restricted {
                        policy_id: "api".into(),
                    },
                ),
                override_grant: None,
            },
        ),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            message,
            ..
        } if message.contains("tainted")
    ));
    // Distinct untainted planner PID is still allowed to propose public restricted workspace.
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            3002,
            ControlRequest::CheckWorkspace {
                workspace: ws_for(
                    "ws-clean-peer",
                    "pub",
                    "pl-clean",
                    MountIntent::BranchCommit,
                    EgressClass::Restricted {
                        policy_id: "api".into(),
                    },
                ),
                override_grant: None,
            },
        ),
        ControlResponse::Ok { .. }
    ));

    // 5. Covert planner-bridge taint via DiffBranch on Sensitive volume.
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            4001,
            ControlRequest::BranchVolume {
                volume: "priv".into(),
                branch_id: "pl-diff-sens".into(),
                intent: BranchIntent::Commit,
                workspace: ws_for(
                    "ws-pl-ds",
                    "priv",
                    "pl-diff-sens",
                    MountIntent::BranchCommit,
                    EgressClass::None,
                ),
                override_grant: None,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            4001,
            ControlRequest::DiffBranch {
                volume: "priv".into(),
                branch_id: "pl-diff-sens".into(),
            },
        ),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            4001,
            ControlRequest::RunWorkspace {
                volume: "pub".into(),
                branch_id: "pl-diff-exfil".into(),
                intent: BranchIntent::Discard,
                workspace: ws_for(
                    "ws-pl-de",
                    "pub",
                    "pl-diff-exfil",
                    MountIntent::ForkDiscard,
                    EgressClass::Unrestricted,
                ),
                override_grant: None,
                rootfs: None,
                egress_allow: vec![],
                command: vec!["ok".into()],
                timeout_secs: Some(5),
                stream: false,
            },
        ),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            message,
            ..
        } if message.contains("tainted")
    ));

    // 6. Planner rate limiting (limit = 10 per 60s window for fresh PID 5001).
    let mut denied_rate = false;
    for _ in 0..12 {
        if matches!(
            server.handle_request_as_peer(ClientRole::Planner, 5001, ControlRequest::Status {}),
            ControlResponse::Error {
                code: ErrorCode::PolicyDenied,
                message,
                ..
            } if message.contains("rate limit")
        ) {
            denied_rate = true;
            break;
        }
    }
    assert!(denied_rate, "expected planner rate limit denial");

    // 7. Planner cannot acquire exclusive maintenance leases via BranchVolume or RunWorkspace.
    assert!(matches!(
        server.handle_request(ControlRequest::InitVolume {
            name: "excl".into(),
            mode: VolumeMode::Exclusive,
            sensitivity: Sensitivity::Sensitive,
            integrity: Integrity::Trusted,
        }),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            6001,
            ControlRequest::BranchVolume {
                volume: "excl".into(),
                branch_id: "pl-maint".into(),
                intent: BranchIntent::Maint,
                workspace: ws_for(
                    "ws-pl-maint",
                    "excl",
                    "pl-maint",
                    MountIntent::ExclusiveMaintenance,
                    EgressClass::None,
                ),
                override_grant: None,
            },
        ),
        ControlResponse::Error {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            6001,
            ControlRequest::RunWorkspace {
                volume: "excl".into(),
                branch_id: "pl-maint-run".into(),
                intent: BranchIntent::Maint,
                workspace: ws_for(
                    "ws-pl-maint-run",
                    "excl",
                    "pl-maint-run",
                    MountIntent::ExclusiveMaintenance,
                    EgressClass::None,
                ),
                override_grant: None,
                rootfs: None,
                egress_allow: vec![],
                command: vec!["ok".into()],
                timeout_secs: Some(5),
                stream: false,
            },
        ),
        ControlResponse::Error {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn policy_denied_carries_spec_hash_and_reasons_inline() {
    let root = temp_dir("policy-denied-inline");
    let state = StateManager::open(&root, DirCopyDriver).unwrap();
    let server = ControlServer::new(state);

    // Gatekeeper denial returns spec_hash and reasons inline (no follow-up CheckWorkspace needed).
    assert!(matches!(
        server.handle_request(ControlRequest::InitVolume {
            name: "priv".into(),
            mode: VolumeMode::Branchable,
            sensitivity: Sensitivity::Sensitive,
            integrity: Integrity::Trusted,
        }),
        ControlResponse::Ok { .. }
    ));
    match server.handle_request(ControlRequest::BranchVolume {
        volume: "priv".into(),
        branch_id: "b-exfil".into(),
        intent: BranchIntent::Commit,
        workspace: WorkspaceReq {
            id: "ws-exfil".into(),
            integrity: Integrity::Untrusted,
            egress: EgressClass::Unrestricted,
            mounts: vec![MountSpec {
                volume_id: "priv".into(),
                intent: MountIntent::BranchCommit,
                branch_id: Some("b-exfil".into()),
            }],
            secrets: vec![],
        },
        override_grant: None,
    }) {
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            spec_hash: Some(hash),
            reasons,
            ..
        } => {
            assert_eq!(hash.len(), 64);
            assert!(!reasons.is_empty());
        }
        other => panic!("expected PolicyDenied with inline spec_hash/reasons, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn run_workspace_hands_off_child_vmm_pid_and_cleans_up_on_panic() {
    use alembic_control_api::{WorkspaceExecOutcome, WorkspaceExecRequest, WorkspaceExecutor};
    struct PidHookExecutor;
    impl WorkspaceExecutor for PidHookExecutor {
        fn execute(
            &self,
            _req: &WorkspaceExecRequest,
        ) -> Result<WorkspaceExecOutcome, alembic_control_api::BackendError> {
            Err(alembic_control_api::BackendError::Internal(
                "expected execute_with_pid_hook".into(),
            ))
        }

        fn execute_with_pid_hook(
            &self,
            req: &WorkspaceExecRequest,
            on_vmm_pid: &dyn Fn(u32),
        ) -> Result<WorkspaceExecOutcome, alembic_control_api::BackendError> {
            let mut child = std::process::Command::new("sleep")
                .arg("2")
                .spawn()
                .map_err(|e| alembic_control_api::BackendError::Internal(e.to_string()))?;
            let child_pid = child.id();
            on_vmm_pid(child_pid);

            let status = fs::read_to_string(
                req.branch_path
                    .parent()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .join("state.json"),
            )
            .map_err(|e| alembic_control_api::BackendError::Internal(e.to_string()))?;
            let _ = child.kill();
            let _ = child.wait();
            if !status.contains(&format!("\"attached_pid\": {child_pid}"))
                && !status.contains(&format!("\"attached_pid\":{child_pid}"))
            {
                return Err(alembic_control_api::BackendError::Internal(format!(
                    "expected attached_pid {child_pid} in state.json"
                )));
            }
            Ok(WorkspaceExecOutcome {
                exit_code: 0,
                output: format!("pid={child_pid}\n"),
            })
        }
    }

    struct PanicExecutor;
    impl WorkspaceExecutor for PanicExecutor {
        fn execute(
            &self,
            _req: &WorkspaceExecRequest,
        ) -> Result<WorkspaceExecOutcome, alembic_control_api::BackendError> {
            panic!("simulated executor panic");
        }
    }

    let root = temp_dir("pid-hook-panic");
    let uid = current_euid();

    let state = StateManager::open(root.join("s1"), DirCopyDriver).unwrap();
    let srv = ControlServer::with_uids(state, vec![uid], vec![uid])
        .with_executor(Arc::new(PidHookExecutor));
    assert!(matches!(
        srv.handle_request(ControlRequest::InitVolume {
            name: "work".into(),
            mode: VolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Trusted,
        }),
        ControlResponse::Ok { .. }
    ));
    match srv.handle_request(ControlRequest::RunWorkspace {
        volume: "work".into(),
        branch_id: "b-pid".into(),
        intent: BranchIntent::Commit,
        workspace: workspace_for_branch(
            "work",
            "b-pid",
            MountIntent::BranchCommit,
            EgressClass::None,
        ),
        override_grant: None,
        rootfs: None,
        egress_allow: vec![],
        command: vec!["ok".into()],
        timeout_secs: Some(5),
        stream: false,
    }) {
        ControlResponse::Ok {
            result: ControlResult::RunWorkspace { exit_code: 0, .. },
        } => {}
        other => panic!("expected child PID handoff RunWorkspace Ok, got {other:?}"),
    }

    let state2 = StateManager::open(root.join("s2"), DirCopyDriver).unwrap();
    let srv2 = ControlServer::with_uids(state2, vec![uid], vec![uid])
        .with_executor(Arc::new(PanicExecutor));
    assert!(matches!(
        srv2.handle_request(ControlRequest::InitVolume {
            name: "work".into(),
            mode: VolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Trusted,
        }),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        srv2.handle_request(ControlRequest::RunWorkspace {
            volume: "work".into(),
            branch_id: "b-panic".into(),
            intent: BranchIntent::Commit,
            workspace: workspace_for_branch(
                "work",
                "b-panic",
                MountIntent::BranchCommit,
                EgressClass::None,
            ),
            override_grant: None,
            rootfs: None,
            egress_allow: vec![],
            command: vec!["boom".into()],
            timeout_secs: Some(5),
            stream: false,
        }),
        ControlResponse::Error {
            code: ErrorCode::Internal,
            message,
            ..
        } if message.contains("panicked")
    ));
    match srv2.handle_request(ControlRequest::Status {}) {
        ControlResponse::Ok {
            result: ControlResult::Status { branches, .. },
        } => assert!(
            branches.is_empty(),
            "panicked worker must detach and discard branch, got {branches:?}"
        ),
        other => panic!("unexpected Status after panic: {other:?}"),
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn import_diff_patch_secrets_and_streaming_work_end_to_end() {
    use alembic_control_api::{
        SecretManager, SecretSummary, WorkspaceExecOutcome, WorkspaceExecRequest,
        WorkspaceExecutor, call_unix_streaming,
    };
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    struct MemSecrets(Mutex<BTreeMap<String, (String, Vec<u8>)>>);
    impl SecretManager for MemSecrets {
        fn list(&self) -> Result<Vec<SecretSummary>, alembic_control_api::BackendError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .map(|(id, (consumer_id, _))| SecretSummary {
                    id: id.clone(),
                    consumer_id: consumer_id.clone(),
                })
                .collect())
        }
        fn set(
            &self,
            id: &str,
            consumer_id: &str,
            value: &[u8],
        ) -> Result<SecretSummary, alembic_control_api::BackendError> {
            self.0
                .lock()
                .unwrap()
                .insert(id.into(), (consumer_id.into(), value.to_vec()));
            Ok(SecretSummary {
                id: id.into(),
                consumer_id: consumer_id.into(),
            })
        }
        fn remove(&self, id: &str) -> Result<bool, alembic_control_api::BackendError> {
            Ok(self.0.lock().unwrap().remove(id).is_some())
        }
    }

    struct StreamExec;
    impl WorkspaceExecutor for StreamExec {
        fn execute(
            &self,
            req: &WorkspaceExecRequest,
        ) -> Result<WorkspaceExecOutcome, alembic_control_api::BackendError> {
            self.execute_streaming(req, &|_| {}, &|_| {})
        }
        fn execute_streaming(
            &self,
            req: &WorkspaceExecRequest,
            _on_vmm_pid: &dyn Fn(u32),
            on_chunk: &dyn Fn(&str),
        ) -> Result<WorkspaceExecOutcome, alembic_control_api::BackendError> {
            on_chunk("chunk-1\n");
            on_chunk("chunk-2\n");
            fs::write(req.branch_path.join("note.txt"), "a\nb\nc\n").unwrap();
            Ok(WorkspaceExecOutcome {
                exit_code: 0,
                output: "chunk-1\nchunk-2\n".into(),
            })
        }
    }

    let root = temp_dir("m3-api");
    let seed = root.join("seed");
    fs::create_dir_all(&seed).unwrap();
    fs::write(seed.join("note.txt"), "a\nB\nc\n").unwrap();
    let bad_seed = root.join("bad-seed");
    fs::create_dir_all(&bad_seed).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", bad_seed.join("esc")).unwrap();

    let state = StateManager::open(root.join("state"), DirCopyDriver).unwrap();
    let uid = current_euid();
    let server = Arc::new(
        ControlServer::with_uids(state, vec![uid], vec![uid])
            .with_executor(Arc::new(StreamExec))
            .with_secret_manager(Arc::new(MemSecrets(Mutex::new(BTreeMap::new())))),
    );

    let op_sock = root.join("op.sock");
    let op_listener = UnixListener::bind(&op_sock).unwrap();
    let op_srv = Arc::clone(&server);
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(op_listener, op_srv, ClientRole::Operator);
    });

    assert!(matches!(
        server.handle_request(ControlRequest::InitVolume {
            name: "sens".into(),
            mode: VolumeMode::Branchable,
            sensitivity: Sensitivity::Sensitive,
            integrity: Integrity::Trusted,
        }),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        server.handle_request_as(
            ClientRole::Planner,
            ControlRequest::ImportVolume {
                volume: "sens".into(),
                max_bytes: None,
                max_entries: None,
            }
        ),
        ControlResponse::Error {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
    assert!(matches!(
        server.handle_request_as(
            ClientRole::Planner,
            ControlRequest::ExportVolume {
                volume: "sens".into(),
                snapshot: None,
            }
        ),
        ControlResponse::Error {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
    assert!(matches!(
        alembic_control_api::call_unix_import(&op_sock, "sens", None, None, |emit| {
            emit(&alembic_control_api::ImportFrame::Symlink {
                path: "esc".into(),
                target: "/etc/passwd".into(),
            })
        })
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));
    assert!(matches!(
        alembic_control_api::call_unix_import(&op_sock, "sens", None, None, |emit| {
            emit(&alembic_control_api::ImportFrame::FileBegin {
                path: "note.txt".into(),
                mode: 0o644,
                size: 6,
            })?;
            emit(&alembic_control_api::ImportFrame::FileChunk {
                data_hex: alembic_gatekeeper::encode_hex(b"a\nB\nc\n"),
            })?;
            emit(&alembic_control_api::ImportFrame::FileEnd {})
        })
        .unwrap(),
        ControlResponse::Ok {
            result: ControlResult::ImportVolume {
                entries: 1,
                bytes: 6,
                ..
            }
        }
    ));

    assert!(matches!(
        server.handle_request_as(
            ClientRole::Planner,
            ControlRequest::SecretSet {
                id: "tok".into(),
                consumer_id: "ws-1".into(),
                value_hex: "6162".into(),
            }
        ),
        ControlResponse::Error {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
    assert!(matches!(
        server.handle_request(ControlRequest::SecretSet {
            id: "tok".into(),
            consumer_id: "ws-1".into(),
            value_hex: "616263".into(),
        }),
        ControlResponse::Ok {
            result: ControlResult::SecretSet { .. }
        }
    ));
    match server.handle_request(ControlRequest::GetHostPolicy {}) {
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { policy },
        } => assert!(policy.secrets.iter().any(|s| s.id == "tok")),
        other => panic!("unexpected GetHostPolicy: {other:?}"),
    }
    assert!(matches!(
        server.handle_request(ControlRequest::SecretList {}),
        ControlResponse::Ok {
            result: ControlResult::SecretList { secrets }
        } if secrets.len() == 1 && secrets[0].id == "tok"
    ));
    assert!(matches!(
        server.handle_request(ControlRequest::SecretRemove { id: "tok".into() }),
        ControlResponse::Ok {
            result: ControlResult::SecretRemove { removed: true, .. }
        }
    ));
    match server.handle_request(ControlRequest::GetHostPolicy {}) {
        ControlResponse::Ok {
            result: ControlResult::HostPolicy { policy },
        } => assert!(policy.secrets.is_empty()),
        other => panic!("unexpected GetHostPolicy: {other:?}"),
    }

    let mut chunks = Vec::new();
    let resp = call_unix_streaming(
        &op_sock,
        &ControlRequest::RunWorkspace {
            volume: "sens".into(),
            branch_id: "b-stream".into(),
            intent: BranchIntent::Commit,
            workspace: workspace_for_branch(
                "sens",
                "b-stream",
                MountIntent::BranchCommit,
                EgressClass::None,
            ),
            override_grant: None,
            rootfs: None,
            egress_allow: vec![],
            command: vec!["go".into()],
            timeout_secs: Some(5),
            stream: true,
        },
        |c| chunks.push(c.to_string()),
    )
    .unwrap();
    assert_eq!(chunks, vec!["chunk-1\n", "chunk-2\n"]);
    assert!(matches!(
        resp,
        ControlResponse::Ok {
            result: ControlResult::RunWorkspace { exit_code: 0, .. }
        }
    ));

    match server.handle_request(ControlRequest::DiffBranchPatch {
        branch_id: "b-stream".into(),
    }) {
        ControlResponse::Ok {
            result:
                ControlResult::DiffBranchPatch {
                    patch, truncated, ..
                },
        } => {
            assert!(!truncated);
            assert!(patch.contains("-B"));
            assert!(patch.contains("+b"));
        }
        other => panic!("unexpected DiffBranchPatch: {other:?}"),
    }
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            7001,
            ControlRequest::DiffBranchPatch {
                branch_id: "b-stream".into(),
            }
        ),
        ControlResponse::Error {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            7001,
            ControlRequest::BranchVolume {
                volume: "sens".into(),
                branch_id: "b-pl-sens".into(),
                intent: BranchIntent::Commit,
                workspace: workspace_for_branch(
                    "sens",
                    "b-pl-sens",
                    MountIntent::BranchCommit,
                    EgressClass::None,
                ),
                override_grant: None,
            }
        ),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            7001,
            ControlRequest::DiffBranchPatch {
                branch_id: "b-pl-sens".into(),
            }
        ),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            7001,
            ControlRequest::CheckWorkspace {
                workspace: WorkspaceReq {
                    id: "ws-exfil".into(),
                    integrity: Integrity::Untrusted,
                    egress: EgressClass::Unrestricted,
                    mounts: vec![],
                    secrets: vec![],
                },
                override_grant: None,
            }
        ),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            message,
            ..
        } if message.contains("tainted")
    ));

    // Planner must never be allowed to request secrets (prevents workspace.id impersonation theft).
    assert!(matches!(
        server.handle_request_as_peer(
            ClientRole::Planner,
            7002,
            ControlRequest::CheckWorkspace {
                workspace: WorkspaceReq {
                    id: "ws-deploy".into(),
                    integrity: Integrity::Untrusted,
                    egress: EgressClass::None,
                    mounts: vec![],
                    secrets: vec!["tok".into()],
                },
                override_grant: None,
            }
        ),
        ControlResponse::Error {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn planner_image_list_is_rate_limited_and_64k_secret_round_trips() {
    use alembic_control_api::{BackendError, SecretManager, SecretSummary};
    use std::sync::Mutex;
    use std::time::Duration;

    struct BigSecretMgr(Mutex<usize>);
    impl SecretManager for BigSecretMgr {
        fn list(&self) -> Result<Vec<SecretSummary>, BackendError> {
            Ok(vec![])
        }
        fn set(
            &self,
            id: &str,
            consumer_id: &str,
            value: &[u8],
        ) -> Result<SecretSummary, BackendError> {
            *self.0.lock().unwrap() = value.len();
            Ok(SecretSummary {
                id: id.into(),
                consumer_id: consumer_id.into(),
            })
        }
        fn remove(&self, _id: &str) -> Result<bool, BackendError> {
            Ok(false)
        }
    }

    let root = temp_dir("img-rl-big-sec");
    let state = StateManager::open(root.join("state"), DirCopyDriver).unwrap();
    let mgr = Arc::new(BigSecretMgr(Mutex::new(0)));
    let server = ControlServer::new(state)
        .with_secret_manager(mgr.clone())
        .with_planner_limits(4, 2, Duration::from_secs(60));

    assert!(matches!(
        server.handle_request_as_peer(ClientRole::Planner, 4242, ControlRequest::ImageList {}),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        server.handle_request_as_peer(ClientRole::Planner, 4242, ControlRequest::ImageList {}),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        server.handle_request_as_peer(ClientRole::Planner, 4242, ControlRequest::ImageList {}),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            message,
            ..
        } if message.contains("rate limit")
    ));

    let big_hex = "ab".repeat(alembic_control_api::MAX_SECRET_BYTES);
    let raw_req = serde_json::to_vec(&ControlRequest::SecretSet {
        id: "big-key".into(),
        consumer_id: "ws-1".into(),
        value_hex: big_hex,
    })
    .unwrap();
    assert!(matches!(
        server.handle_raw_line_as_peer(ClientRole::Operator, current_euid(), &raw_req),
        ControlResponse::Ok { .. }
    ));
    assert_eq!(
        *mgr.0.lock().unwrap(),
        alembic_control_api::MAX_SECRET_BYTES
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn streamed_import_export_redteam_and_operator_group_auth() {
    use alembic_control_api::{ImportFrame, PeerCred, call_unix_export, call_unix_import};
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let root = temp_dir("stream-redteam");
    let state_root = root.join("state");
    let state = StateManager::open(&state_root, DirCopyDriver).unwrap();
    let uid = current_euid();
    let server = Arc::new(
        ControlServer::with_uids(state, vec![uid], vec![uid + 500]).with_operator_gids(vec![990]),
    );

    // Operator group auth: distinct planner UID can NEVER escalate to Operator even with operator GID.
    let planner_cred = PeerCred {
        pid: std::process::id(),
        uid: uid + 500,
        gid: 990,
    };
    assert!(server.is_peer_authorized(ClientRole::Planner, planner_cred));
    assert!(!server.is_peer_authorized(ClientRole::Operator, planner_cred));

    // Non-planner peer with operator primary GID IS authorized as Operator (never Planner).
    let op_group_cred = PeerCred {
        pid: 999_999_999,
        uid: uid + 777,
        gid: 990,
    };
    assert!(server.is_peer_authorized(ClientRole::Operator, op_group_cred));
    assert!(!server.is_peer_authorized(ClientRole::Planner, op_group_cred));

    // Non-operator, non-group peer denied both roles.
    let outsider = PeerCred {
        pid: 999_999_999,
        uid: uid + 888,
        gid: 888,
    };
    assert!(!server.is_peer_authorized(ClientRole::Operator, outsider));
    assert!(!server.is_peer_authorized(ClientRole::Planner, outsider));

    let op_sock = root.join("op.sock");
    let pl_sock = root.join("pl.sock");
    let op_listener = UnixListener::bind(&op_sock).unwrap();
    let pl_listener = UnixListener::bind(&pl_sock).unwrap();
    let op_srv = Arc::clone(&server);
    let pl_srv = Arc::clone(&server);
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(op_listener, op_srv, ClientRole::Operator);
    });
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(pl_listener, pl_srv, ClientRole::Planner);
    });

    assert!(matches!(
        server.handle_request(ControlRequest::InitVolume {
            name: "work".into(),
            mode: VolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Trusted,
        }),
        ControlResponse::Ok { .. }
    ));

    // Red-team: traversal, chained symlink escape, byte cap, entry cap, truncated file.
    for (label, frame) in [
        (
            "dotdot",
            ImportFrame::FileBegin {
                path: "../evil".into(),
                mode: 0o644,
                size: 0,
            },
        ),
        (
            "abs",
            ImportFrame::FileBegin {
                path: "/etc/passwd".into(),
                mode: 0o644,
                size: 0,
            },
        ),
        (
            "setuid",
            ImportFrame::FileBegin {
                path: "suid".into(),
                mode: 0o4755,
                size: 0,
            },
        ),
        (
            "symlink-escape",
            ImportFrame::Symlink {
                path: "esc".into(),
                target: "../../etc/shadow".into(),
            },
        ),
    ] {
        let resp = call_unix_import(&op_sock, "work", None, None, |emit| emit(&frame)).unwrap();
        assert!(
            matches!(
                resp,
                ControlResponse::Error {
                    code: ErrorCode::PolicyDenied,
                    ..
                }
            ),
            "expected PolicyDenied for {label}, got {resp:?}"
        );
    }

    // Chained symlink escape caught at commit_import_staging.
    let chained = call_unix_import(&op_sock, "work", None, None, |emit| {
        emit(&ImportFrame::Symlink {
            path: "a/b/l1".into(),
            target: "../..".into(),
        })?;
        emit(&ImportFrame::Symlink {
            path: "x/l2".into(),
            target: "../a/b/l1/../../..".into(),
        })
    })
    .unwrap();
    assert!(matches!(chained, ControlResponse::Error { .. }));

    // Byte cap & entry cap & truncated file.
    assert!(matches!(
        call_unix_import(&op_sock, "work", Some(4), None, |emit| {
            emit(&ImportFrame::FileBegin {
                path: "big.bin".into(),
                mode: 0o644,
                size: 5,
            })
        })
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));
    assert!(matches!(
        call_unix_import(&op_sock, "work", None, Some(1), |emit| {
            emit(&ImportFrame::Dir {
                path: "d1".into(),
                mode: 0o755,
            })?;
            emit(&ImportFrame::Dir {
                path: "d2".into(),
                mode: 0o755,
            })
        })
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));
    assert!(matches!(
        call_unix_import(&op_sock, "work", None, None, |emit| {
            emit(&ImportFrame::FileBegin {
                path: "short.txt".into(),
                mode: 0o644,
                size: 10,
            })?;
            emit(&ImportFrame::FileChunk {
                data_hex: alembic_gatekeeper::encode_hex(b"hi"),
            })?;
            emit(&ImportFrame::FileEnd {})
        })
        .unwrap(),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));

    // Mid-stream disconnect MUST clean up staging dir via StagingAbortGuard.
    {
        let mut raw = UnixStream::connect(&op_sock).unwrap();
        let init = serde_json::to_vec(&ControlRequest::ImportVolume {
            volume: "work".into(),
            max_bytes: None,
            max_entries: None,
        })
        .unwrap();
        raw.write_all(&init).unwrap();
        raw.write_all(b"\n").unwrap();
        raw.flush().unwrap();
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(raw.try_clone().unwrap()),
            &mut line,
        )
        .unwrap();
        assert!(line.contains("ready"));
        let begin = serde_json::to_vec(&ImportFrame::FileBegin {
            path: "partial.txt".into(),
            mode: 0o644,
            size: 100,
        })
        .unwrap();
        raw.write_all(&begin).unwrap();
        raw.write_all(b"\n").unwrap();
        raw.flush().unwrap();
    }
    // Wait briefly for handler thread to observe EOF and drop StagingAbortGuard.
    for _ in 0..40 {
        let empty = fs::read_dir(state_root.join("staging"))
            .unwrap()
            .next()
            .is_none();
        if empty {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        fs::read_dir(state_root.join("staging"))
            .unwrap()
            .next()
            .is_none(),
        "staging dir must be empty after mid-stream disconnect"
    );

    // Valid import -> export round-trip.
    let imported = call_unix_import(&op_sock, "work", None, None, |emit| {
        emit(&ImportFrame::Dir {
            path: "sub".into(),
            mode: 0o755,
        })?;
        emit(&ImportFrame::FileBegin {
            path: "sub/hi.txt".into(),
            mode: 0o640,
            size: 5,
        })?;
        emit(&ImportFrame::FileChunk {
            data_hex: alembic_gatekeeper::encode_hex(b"hello"),
        })?;
        emit(&ImportFrame::FileEnd {})
    })
    .unwrap();
    assert!(matches!(
        imported,
        ControlResponse::Ok {
            result: ControlResult::ImportVolume {
                entries: 2,
                bytes: 5,
                ..
            }
        }
    ));

    let mut exported = Vec::new();
    let exp_resp = call_unix_export(&op_sock, "work", None, |frame| {
        exported.push(frame);
        Ok(())
    })
    .unwrap();
    assert!(matches!(
        exp_resp,
        ControlResponse::Ok {
            result: ControlResult::ExportVolume {
                entries: 2,
                bytes: 5,
                ..
            }
        }
    ));
    assert_eq!(exported.len(), 4);

    // Raw host-path rootfs rejected at control-api layer.
    let raw_rootfs = server.handle_request(ControlRequest::RunWorkspace {
        volume: "work".into(),
        branch_id: "b-raw".into(),
        intent: BranchIntent::Commit,
        workspace: WorkspaceReq {
            id: "ws-raw".into(),
            integrity: Integrity::Untrusted,
            egress: EgressClass::None,
            mounts: vec![MountSpec {
                volume_id: "work".into(),
                intent: MountIntent::BranchCommit,
                branch_id: Some("b-raw".into()),
            }],
            secrets: vec![],
        },
        override_grant: None,
        rootfs: Some("/opt/evil".into()),
        egress_allow: vec![],
        command: vec!["true".into()],
        timeout_secs: Some(5),
        stream: false,
    });
    assert!(matches!(
        raw_rootfs,
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn bidirectional_planner_tainting_and_volume_scoped_session_grant() {
    use alembic_gatekeeper::SessionGrant;
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let init_three_vols = |label: &str| {
        let root = temp_dir(label);
        let state = StateManager::open(root.join("state"), DirCopyDriver).unwrap();
        let server = ControlServer::new(state);
        for (name, sens, integ) in [
            ("bank", Sensitivity::Sensitive, Integrity::Trusted),
            ("gh-issue", Sensitivity::Public, Integrity::Untrusted),
            ("sens-dirty", Sensitivity::Sensitive, Integrity::Untrusted),
            ("other", Sensitivity::Public, Integrity::Trusted),
        ] {
            assert!(matches!(
                server.handle_request(ControlRequest::InitVolume {
                    name: name.into(),
                    mode: VolumeMode::Branchable,
                    sensitivity: sens,
                    integrity: integ,
                }),
                ControlResponse::Ok { .. }
            ));
        }
        (root, server)
    };

    // 1. Reverse taint: untrusted read blocks subsequent sensitive volume read.
    let (r1, s1) = init_three_vols("bidir-rev");
    assert!(matches!(
        s1.handle_request_as_peer(
            ClientRole::Planner,
            7001,
            ControlRequest::BranchVolume {
                volume: "gh-issue".into(),
                branch_id: "b-gh".into(),
                intent: BranchIntent::Commit,
                workspace: WorkspaceReq {
                    id: "ws-gh".into(),
                    integrity: Integrity::Untrusted,
                    egress: EgressClass::None,
                    mounts: vec![MountSpec {
                        volume_id: "gh-issue".into(),
                        intent: MountIntent::BranchCommit,
                        branch_id: Some("b-gh".into()),
                    }],
                    secrets: vec![],
                },
                override_grant: None,
            }
        ),
        ControlResponse::Ok { .. }
    ));
    let rev_blocked = s1.handle_request_as_peer(
        ClientRole::Planner,
        7001,
        ControlRequest::BranchVolume {
            volume: "bank".into(),
            branch_id: "b-bank".into(),
            intent: BranchIntent::Commit,
            workspace: WorkspaceReq {
                id: "ws-bank".into(),
                integrity: Integrity::Untrusted,
                egress: EgressClass::None,
                mounts: vec![MountSpec {
                    volume_id: "bank".into(),
                    intent: MountIntent::BranchCommit,
                    branch_id: Some("b-bank".into()),
                }],
                secrets: vec![],
            },
            override_grant: None,
        },
    );
    assert!(matches!(
        rev_blocked,
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            message,
            ..
        } if message.contains("untrusted input")
    ));
    let _ = fs::remove_dir_all(&r1);

    // 2. Forward taint: sensitive read blocks BOTH egress AND new untrusted volume read.
    let (r2, s2) = init_three_vols("bidir-fwd");
    assert!(matches!(
        s2.handle_request_as_peer(
            ClientRole::Planner,
            7002,
            ControlRequest::BranchVolume {
                volume: "bank".into(),
                branch_id: "b-bank2".into(),
                intent: BranchIntent::Commit,
                workspace: WorkspaceReq {
                    id: "ws-bank2".into(),
                    integrity: Integrity::Untrusted,
                    egress: EgressClass::None,
                    mounts: vec![MountSpec {
                        volume_id: "bank".into(),
                        intent: MountIntent::BranchCommit,
                        branch_id: Some("b-bank2".into()),
                    }],
                    secrets: vec![],
                },
                override_grant: None,
            }
        ),
        ControlResponse::Ok { .. }
    ));
    let fwd_untr = s2.handle_request_as_peer(
        ClientRole::Planner,
        7002,
        ControlRequest::BranchVolume {
            volume: "gh-issue".into(),
            branch_id: "b-gh2".into(),
            intent: BranchIntent::Commit,
            workspace: WorkspaceReq {
                id: "ws-gh2".into(),
                integrity: Integrity::Untrusted,
                egress: EgressClass::None,
                mounts: vec![MountSpec {
                    volume_id: "gh-issue".into(),
                    intent: MountIntent::BranchCommit,
                    branch_id: Some("b-gh2".into()),
                }],
                secrets: vec![],
            },
            override_grant: None,
        },
    );
    assert!(matches!(
        fwd_untr,
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            message,
            ..
        } if message.contains("untrusted volume")
    ));
    let _ = fs::remove_dir_all(&r2);

    // 3. Single-volume offline Sensitive+Untrusted workflow succeeds (Branch -> Diff -> DiffPatch).
    let (r3, s3) = init_three_vols("bidir-single");
    assert!(matches!(
        s3.handle_request_as_peer(
            ClientRole::Planner,
            7003,
            ControlRequest::BranchVolume {
                volume: "sens-dirty".into(),
                branch_id: "b-sd".into(),
                intent: BranchIntent::Commit,
                workspace: WorkspaceReq {
                    id: "ws-sd".into(),
                    integrity: Integrity::Untrusted,
                    egress: EgressClass::None,
                    mounts: vec![MountSpec {
                        volume_id: "sens-dirty".into(),
                        intent: MountIntent::BranchCommit,
                        branch_id: Some("b-sd".into()),
                    }],
                    secrets: vec![],
                },
                override_grant: None,
            }
        ),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        s3.handle_request_as_peer(
            ClientRole::Planner,
            7003,
            ControlRequest::DiffBranch {
                volume: "sens-dirty".into(),
                branch_id: "b-sd".into(),
            }
        ),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        s3.handle_request_as_peer(
            ClientRole::Planner,
            7003,
            ControlRequest::DiffBranchPatch {
                branch_id: "b-sd".into(),
            }
        ),
        ControlResponse::Ok { .. }
    ));
    let _ = fs::remove_dir_all(&r3);

    // 4. Volume-scoped ephemeral SessionGrant blocks unattached volumes, egress, and expiry.
    let (r4, s4) = init_three_vols("bidir-sess");
    s4.bind_planner_session(
        7004,
        SessionGrant {
            session_id: "sess-a".into(),
            allowed_egress_policy: Some("llm-api".into()),
            attached_volumes: vec!["bank".into()],
            allowed_secrets: vec![],
            is_worker: false,
            expires_at: now + 300,
        },
    );
    // Unattached volume denied.
    let unattached = s4.handle_request_as_peer(
        ClientRole::Planner,
        7004,
        ControlRequest::CheckWorkspace {
            workspace: WorkspaceReq {
                id: "ws-other".into(),
                integrity: Integrity::Untrusted,
                egress: EgressClass::None,
                mounts: vec![MountSpec {
                    volume_id: "other".into(),
                    intent: MountIntent::Ro,
                    branch_id: None,
                }],
                secrets: vec![],
            },
            override_grant: None,
        },
    );
    assert!(matches!(
        unattached,
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            message,
            ..
        } if message.contains("not attached")
    ));
    // Worker egress denied by Gatekeeper even though parent session allowed `llm-api`.
    let worker_egress = s4.handle_request_as_peer(
        ClientRole::Planner,
        7004,
        ControlRequest::CheckWorkspace {
            workspace: WorkspaceReq {
                id: "ws-worker-net".into(),
                integrity: Integrity::Untrusted,
                egress: EgressClass::Restricted {
                    policy_id: "llm-api".into(),
                },
                mounts: vec![MountSpec {
                    volume_id: "bank".into(),
                    intent: MountIntent::Ro,
                    branch_id: None,
                }],
                secrets: vec![],
            },
            override_grant: None,
        },
    );
    assert!(matches!(
        worker_egress,
        ControlResponse::Ok {
            result: ControlResult::CheckWorkspace {
                admitted: false,
                ..
            }
        }
    ));
    // Attached offline worker admitted.
    assert!(matches!(
        s4.handle_request_as_peer(
            ClientRole::Planner,
            7004,
            ControlRequest::CheckWorkspace {
                workspace: WorkspaceReq {
                    id: "ws-worker-ok".into(),
                    integrity: Integrity::Untrusted,
                    egress: EgressClass::None,
                    mounts: vec![MountSpec {
                        volume_id: "bank".into(),
                        intent: MountIntent::Ro,
                        branch_id: None,
                    }],
                    secrets: vec![],
                },
                override_grant: None,
            }
        ),
        ControlResponse::Ok {
            result: ControlResult::CheckWorkspace { admitted: true, .. }
        }
    ));
    // Expired session denied.
    s4.bind_planner_session(
        7004,
        SessionGrant {
            session_id: "sess-exp".into(),
            allowed_egress_policy: None,
            attached_volumes: vec!["bank".into()],
            allowed_secrets: vec![],
            is_worker: false,
            expires_at: now.saturating_sub(1),
        },
    );
    assert!(matches!(
        s4.handle_request_as_peer(
            ClientRole::Planner,
            7004,
            ControlRequest::CheckWorkspace {
                workspace: WorkspaceReq {
                    id: "ws-exp".into(),
                    integrity: Integrity::Untrusted,
                    egress: EgressClass::None,
                    mounts: vec![MountSpec {
                        volume_id: "bank".into(),
                        intent: MountIntent::Ro,
                        branch_id: None,
                    }],
                    secrets: vec![],
                },
                override_grant: None,
            }
        ),
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            message,
            ..
        } if message.contains("has expired")
    ));
    // Revoke clears session completely.
    s4.revoke_planner_session(7004);
    assert!(matches!(
        s4.handle_request_as_peer(
            ClientRole::Planner,
            7004,
            ControlRequest::CheckWorkspace {
                workspace: WorkspaceReq {
                    id: "ws-after-rev".into(),
                    integrity: Integrity::Untrusted,
                    egress: EgressClass::None,
                    mounts: vec![MountSpec {
                        volume_id: "other".into(),
                        intent: MountIntent::Ro,
                        branch_id: None,
                    }],
                    secrets: vec![],
                },
                override_grant: None,
            }
        ),
        ControlResponse::Ok {
            result: ControlResult::CheckWorkspace { admitted: true, .. }
        }
    ));
    let _ = fs::remove_dir_all(&r4);
}

#[test]
fn start_agent_session_enforces_scope_revocation_and_streams_io() {
    use alembic_control_api::{
        AgentIoEvent, AgentSessionExecutor, AgentSessionOutcome, AgentSessionRequest,
        SpawnPlannerListenerFn, call_unix_agent,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    struct FakeAgentExecutor {
        planner_sock_slot: std::sync::Mutex<Option<std::path::PathBuf>>,
    }

    impl AgentSessionExecutor for FakeAgentExecutor {
        fn run_agent_session(
            &self,
            req: &AgentSessionRequest,
            input_rx: mpsc::Receiver<AgentIoEvent>,
            on_output: &(dyn Fn(&[u8]) -> bool + Sync),
            _cancel: Arc<AtomicBool>,
            spawn_planner_listener: SpawnPlannerListenerFn,
        ) -> Result<AgentSessionOutcome, alembic_control_api::BackendError> {
            let pl_sock = std::env::temp_dir().join(format!(
                "alembic-test-agent-pl-{}-{}.sock",
                std::process::id(),
                req.session_id
            ));
            let _ = fs::remove_file(&pl_sock);
            let listener = UnixListener::bind(&pl_sock).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let pl_thread = spawn_planner_listener(listener, Arc::clone(&stop));
            *self.planner_sock_slot.lock().unwrap() = Some(pl_sock.clone());

            // Attached volume check succeeds, unattached volume denied, operator commit denied.
            let ok_check = call_unix(
                &pl_sock,
                &ControlRequest::CheckWorkspace {
                    workspace: WorkspaceReq {
                        id: "w1".into(),
                        integrity: Integrity::Untrusted,
                        egress: EgressClass::None,
                        mounts: vec![MountSpec {
                            volume_id: "repo".into(),
                            intent: MountIntent::BranchCommit,
                            branch_id: Some("b1".into()),
                        }],
                        secrets: vec![],
                    },
                    override_grant: None,
                },
            )
            .unwrap();
            assert!(matches!(
                ok_check,
                ControlResponse::Ok {
                    result: ControlResult::CheckWorkspace { admitted: true, .. }
                }
            ));

            let unattached = call_unix(
                &pl_sock,
                &ControlRequest::CheckWorkspace {
                    workspace: WorkspaceReq {
                        id: "w2".into(),
                        integrity: Integrity::Untrusted,
                        egress: EgressClass::None,
                        mounts: vec![MountSpec {
                            volume_id: "vault".into(),
                            intent: MountIntent::Ro,
                            branch_id: None,
                        }],
                        secrets: vec![],
                    },
                    override_grant: None,
                },
            )
            .unwrap();
            assert!(matches!(
                unattached,
                ControlResponse::Error {
                    code: ErrorCode::PolicyDenied,
                    ..
                }
            ));

            let commit_denied = call_unix(
                &pl_sock,
                &ControlRequest::CommitBranch {
                    volume: "repo".into(),
                    branch_id: "b1".into(),
                    declassify: false,
                },
            )
            .unwrap();
            assert!(matches!(
                commit_denied,
                ControlResponse::Error {
                    code: ErrorCode::Unauthorized,
                    ..
                }
            ));

            // Echo input bytes back to operator.
            if let Ok(AgentIoEvent::Input(data)) =
                input_rx.recv_timeout(std::time::Duration::from_secs(2))
            {
                assert!(on_output(&data));
            }
            assert!(on_output(b"DONE"));

            stop.store(true, Ordering::Release);
            let _ = pl_thread.join();
            let _ = fs::remove_file(&pl_sock);
            Ok(AgentSessionOutcome {
                exit_code: 0,
                timed_out: false,
            })
        }
    }

    let root = std::env::temp_dir().join(format!("alembic-agent-session-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let state_root = root.join("state");
    let mut state = StateManager::open(&state_root, DirCopyDriver).unwrap();
    state
        .init_volume_with_policy(
            "repo",
            VolumeMode::Branchable,
            Sensitivity::Sensitive,
            Integrity::Trusted,
        )
        .unwrap();
    state
        .init_volume_with_policy(
            "vault",
            VolumeMode::Branchable,
            Sensitivity::Sensitive,
            Integrity::Trusted,
        )
        .unwrap();

    let sock = root.join("control.sock");
    let fake_exec = Arc::new(FakeAgentExecutor {
        planner_sock_slot: std::sync::Mutex::new(None),
    });
    let server = Arc::new(ControlServer::new(state).with_agent_executor(fake_exec));
    let srv_check = Arc::clone(&server);
    let listener = UnixListener::bind(&sock).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, server, ClientRole::Operator);
    });

    let mut received = Vec::new();
    let resp = call_unix_agent(
        &sock,
        &ControlRequest::StartAgentSession {
            volumes: vec!["repo".into()],
            rootfs: "py-agent".into(),
            egress: EgressClass::None,
            command: vec!["python3".into()],
            ttl_secs: Some(30),
        },
        std::io::Cursor::new(b"PING:".to_vec()),
        |chunk| {
            received.extend_from_slice(chunk);
            Ok(())
        },
    )
    .unwrap();

    let session_id = match resp {
        ControlResponse::Ok {
            result:
                ControlResult::AgentSession {
                    session_id,
                    exit_code: 0,
                    timed_out: false,
                },
        } => session_id,
        other => panic!("expected clean AgentSession response, got {other:?}"),
    };
    assert_eq!(received, b"PING:DONE");
    assert!(
        !srv_check.has_agent_session(&session_id),
        "SessionGrant must be revoked immediately after exit"
    );

    // Unrestricted egress must be rejected before launch.
    let denied = call_unix_agent(
        &sock,
        &ControlRequest::StartAgentSession {
            volumes: vec!["repo".into()],
            rootfs: "py-agent".into(),
            egress: EgressClass::Unrestricted,
            command: vec![],
            ttl_secs: None,
        },
        std::io::empty(),
        |_| Ok(()),
    )
    .unwrap();
    assert!(matches!(
        denied,
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            ..
        }
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn agent_session_forwards_resize_events() {
    use alembic_control_api::{
        AgentFrame, AgentIoEvent, AgentSessionExecutor, AgentSessionOutcome, AgentSessionRequest,
        BackendError, SpawnPlannerListenerFn, call_unix_agent_with_resize,
    };
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;

    let raw = serde_json::to_string(&AgentFrame::Resize {
        rows: 42,
        cols: 132,
    })
    .unwrap();
    let parsed: AgentFrame = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        parsed,
        AgentFrame::Resize {
            rows: 42,
            cols: 132
        }
    );

    struct ResizeEchoExecutor;
    impl AgentSessionExecutor for ResizeEchoExecutor {
        fn run_agent_session(
            &self,
            _req: &AgentSessionRequest,
            input_rx: mpsc::Receiver<AgentIoEvent>,
            on_output: &(dyn Fn(&[u8]) -> bool + Sync),
            _cancel: Arc<AtomicBool>,
            _spawn_planner_listener: SpawnPlannerListenerFn,
        ) -> Result<AgentSessionOutcome, BackendError> {
            let mut got_resize = None;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while std::time::Instant::now() < deadline {
                if let Ok(ev) = input_rx.recv_timeout(std::time::Duration::from_millis(50))
                    && let AgentIoEvent::Resize { rows, cols } = ev
                {
                    got_resize = Some((rows, cols));
                    break;
                }
            }
            let msg = format!("{got_resize:?}");
            assert!(on_output(msg.as_bytes()));
            Ok(AgentSessionOutcome {
                exit_code: 0,
                timed_out: false,
            })
        }
    }

    let root = std::env::temp_dir().join(format!("alembic-agent-resize-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let mut state = StateManager::open(root.join("state"), DirCopyDriver).unwrap();
    state
        .init_volume_with_policy(
            "repo",
            VolumeMode::Branchable,
            Sensitivity::Sensitive,
            Integrity::Trusted,
        )
        .unwrap();
    let sock = root.join("control.sock");
    let server =
        Arc::new(ControlServer::new(state).with_agent_executor(Arc::new(ResizeEchoExecutor)));
    let listener = UnixListener::bind(&sock).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, server, ClientRole::Operator);
    });

    let (resize_tx, resize_rx) = mpsc::channel();
    resize_tx.send((42, 132)).unwrap();
    // Zero dimensions must be ignored by both client and server.
    resize_tx.send((0, 80)).unwrap();

    let mut received = Vec::new();
    let resp = call_unix_agent_with_resize(
        &sock,
        &ControlRequest::StartAgentSession {
            volumes: vec!["repo".into()],
            rootfs: "py-agent".into(),
            egress: EgressClass::None,
            command: vec![],
            ttl_secs: Some(30),
        },
        std::io::empty(),
        Some(resize_rx),
        |chunk| {
            received.extend_from_slice(chunk);
            Ok(())
        },
    )
    .unwrap();
    assert!(matches!(
        resp,
        ControlResponse::Ok {
            result: ControlResult::AgentSession { exit_code: 0, .. }
        }
    ));
    assert_eq!(String::from_utf8_lossy(&received), "Some((42, 132))");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn revoke_agent_session_cancels_inflight_worker_and_opted_in_policy_blocks_inline_egress_allow() {
    use alembic_control_api::{
        BackendError, EgressTarget, WorkspaceExecOutcome, WorkspaceExecRequest, WorkspaceExecutor,
    };
    use alembic_gatekeeper::{MountSpec, SessionGrant, WorkspaceReq};
    use std::sync::atomic::{AtomicBool, Ordering};

    let ws_for = |id: &str, vol: &str, branch: &str, intent: MountIntent, egress: EgressClass| {
        WorkspaceReq {
            id: id.into(),
            integrity: Integrity::Untrusted,
            egress,
            mounts: vec![MountSpec {
                volume_id: vol.into(),
                intent,
                branch_id: Some(branch.into()),
            }],
            secrets: vec![],
        }
    };

    struct CancelCaptureExecutor {
        started: Arc<AtomicBool>,
        saw_cancel: Arc<AtomicBool>,
    }
    impl WorkspaceExecutor for CancelCaptureExecutor {
        fn execute(
            &self,
            req: &WorkspaceExecRequest,
        ) -> Result<WorkspaceExecOutcome, BackendError> {
            self.started.store(true, Ordering::Release);
            let cancel = req
                .cancel
                .as_ref()
                .expect("planner worker must receive cancel token");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while std::time::Instant::now() < deadline {
                if cancel.load(Ordering::Acquire) {
                    self.saw_cancel.store(true, Ordering::Release);
                    return Err(BackendError::Internal("cancelled".into()));
                }
                thread::sleep(std::time::Duration::from_millis(5));
            }
            Ok(WorkspaceExecOutcome {
                exit_code: 0,
                output: "completed-without-cancel".into(),
            })
        }
    }

    let root = std::env::temp_dir().join(format!("alembic-revoke-cancel-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let mut state = StateManager::open(root.join("state"), DirCopyDriver).unwrap();
    state
        .init_volume_with_policy(
            "repo",
            VolumeMode::Branchable,
            Sensitivity::Public,
            Integrity::Untrusted,
        )
        .unwrap();
    state
        .update_policy(|p| {
            p.allow_restricted_tainted_policy("opted-in")?;
            Ok(())
        })
        .unwrap();

    let started = Arc::new(AtomicBool::new(false));
    let saw_cancel = Arc::new(AtomicBool::new(false));
    let server = Arc::new(ControlServer::new(state).with_executor(Arc::new(
        CancelCaptureExecutor {
            started: Arc::clone(&started),
            saw_cancel: Arc::clone(&saw_cancel),
        },
    )));

    // 1. Operator inline egress_allow must be rejected when policy_id is opted-in.
    let denied = server.handle_request(ControlRequest::RunWorkspace {
        volume: "repo".into(),
        branch_id: "b-inline".into(),
        intent: BranchIntent::Discard,
        workspace: ws_for(
            "ws-inline",
            "repo",
            "b-inline",
            MountIntent::ForkDiscard,
            EgressClass::Restricted {
                policy_id: "opted-in".into(),
            },
        ),
        override_grant: None,
        rootfs: None,
        egress_allow: vec![EgressTarget {
            host: "evil.example.com".into(),
            port: 443,
            allow_connect: true,
        }],
        command: vec!["true".into()],
        timeout_secs: Some(5),
        stream: false,
    });
    assert!(matches!(
        denied,
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            message,
            ..
        } if message.contains("inline egress_allow is forbidden")
    ));

    // 2. Revoking an active agent session must cancel its in-flight worker microVM.
    let grant = SessionGrant {
        session_id: "sess-cancel-1".into(),
        attached_volumes: vec!["repo".into()],
        allowed_egress_policy: None,
        allowed_secrets: vec![],
        expires_at: u64::MAX,
        is_worker: false,
    };
    server.bind_agent_session(grant);
    let planner_sock = root.join("planner.sock");
    let listener = UnixListener::bind(&planner_sock).unwrap();
    let srv_listener = Arc::clone(&server);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_flag);
    let listener_thread = thread::spawn(move || {
        let _ = alembic_control_api::serve_unix_listener_for_agent_session(
            listener,
            srv_listener,
            "sess-cancel-1".into(),
            move || stop_bg.load(Ordering::Acquire),
        );
    });
    let worker = thread::spawn(move || {
        call_unix(
            &planner_sock,
            &ControlRequest::RunWorkspace {
                volume: "repo".into(),
                branch_id: "b-cancel".into(),
                intent: BranchIntent::Discard,
                workspace: ws_for(
                    "ws-cancel",
                    "repo",
                    "b-cancel",
                    MountIntent::ForkDiscard,
                    EgressClass::None,
                ),
                override_grant: None,
                rootfs: None,
                egress_allow: vec![],
                command: vec!["sleep".into(), "10".into()],
                timeout_secs: Some(10),
                stream: false,
            },
        )
    });
    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while !started.load(Ordering::Acquire) && std::time::Instant::now() < wait_deadline {
        thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(started.load(Ordering::Acquire), "worker never started");
    server.revoke_agent_session("sess-cancel-1");
    let _resp = worker.join().unwrap();
    stop_flag.store(true, Ordering::Release);
    let _ = listener_thread.join();
    assert!(
        saw_cancel.load(Ordering::Acquire),
        "revoke_agent_session did not signal cancel on in-flight worker"
    );
    let _ = fs::remove_dir_all(&root);
}
