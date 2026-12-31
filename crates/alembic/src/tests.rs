    use super::*;
    use std::collections::BTreeMap;
    use std::path::Path;
    use alembic_gatekeeper::{
        Integrity, MountSpec, Sensitivity, ServiceSpec, VolumeMode as GateVolumeMode, VolumeSpec,
        WorkspaceReq,
    };
    use alembic_secret_broker::SecretVault;
    use alembic_vmm::EphemeralResult;
    use state_btrfs::{DirCopyDriver, VolumeMode as StateVolumeMode};
    use std::fs::DirBuilder;
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::thread;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct CountingRunner {
        calls: AtomicUsize,
        write_file: Option<(&'static str, &'static str)>,
        fail_run: bool,
    }

    impl EphemeralRunner for CountingRunner {
        fn run(
            &self,
            state_dir: &Path,
            _command: &[String],
            _timeout: Duration,
        ) -> Result<EphemeralResult> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_run {
                return Err(AlembicError::Vmm(VmmError::Timeout(Duration::from_secs(1))));
            }
            if let Some((name, content)) = self.write_file {
                fs::write(state_dir.join(name), content)?;
            }
            Ok(EphemeralResult {
                exit_code: 0,
                serial_log: "mock-ok".into(),
            })
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("alembic-test-{label}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn notes_spec(ws_id: &str, branch_id: &str, egress: EgressClass) -> SystemSpec {
        SystemSpec {
            volumes: vec![VolumeSpec {
                id: "notes".into(),
                mode: GateVolumeMode::Branchable,
                sensitivity: Sensitivity::Sensitive,
                integrity: Integrity::Trusted,
            }],
            secrets: vec![],
            services: vec![ServiceSpec {
                id: "notes-svc".into(),
                integrity: Integrity::Trusted,
                has_ingress: false,
                egress: EgressClass::None,
                mounts: vec![MountSpec {
                    volume_id: "notes".into(),
                    intent: MountIntent::Ro,
                    branch_id: None,
                }],
                secrets: vec![],
            }],
            pipes: vec![],
            active_leases: vec![],
            allowed_restricted_tainted_policies: vec![],
            workspace: WorkspaceReq {
                id: ws_id.into(),
                integrity: Integrity::Untrusted,
                egress,
                mounts: vec![MountSpec {
                    volume_id: "notes".into(),
                    intent: MountIntent::BranchCommit,
                    branch_id: Some(branch_id.into()),
                }],
                secrets: vec![],
            },
            now_epoch_s: current_epoch_s(),
            override_grant: None,
            session_grant: None,
        }
    }

    fn ledger_spec(ws_id: &str, branch_id: Option<&str>, intent: MountIntent) -> SystemSpec {
        SystemSpec {
            volumes: vec![VolumeSpec {
                id: "ledger".into(),
                mode: GateVolumeMode::Exclusive,
                sensitivity: Sensitivity::Sensitive,
                integrity: Integrity::Trusted,
            }],
            secrets: vec![],
            services: vec![ServiceSpec {
                id: "sqlite-svc".into(),
                integrity: Integrity::Trusted,
                has_ingress: false,
                egress: EgressClass::None,
                mounts: vec![],
                secrets: vec![],
            }],
            pipes: vec![],
            active_leases: vec![],
            allowed_restricted_tainted_policies: vec![],
            workspace: WorkspaceReq {
                id: ws_id.into(),
                integrity: Integrity::Untrusted,
                egress: EgressClass::None,
                mounts: vec![MountSpec {
                    volume_id: "ledger".into(),
                    intent,
                    branch_id: branch_id.map(ToOwned::to_owned),
                }],
                secrets: vec![],
            },
            now_epoch_s: current_epoch_s(),
            override_grant: None,
            session_grant: None,
        }
    }

    #[test]
    fn denied_workspace_never_branches_or_launches_vmm() {
        let root = temp_dir("deny");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();

        let runner = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("leak.txt", "bad")),
            fail_run: false,
        };
        let bad_spec = notes_spec("bad-ws", "bad-b1", EgressClass::Unrestricted);

        let out = run_gated_workspace(
            &mut state,
            &runner,
            &bad_spec,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();

        assert!(matches!(out, WorkspaceOutcome::Denied(_)));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn admitted_workspace_branches_diffs_and_commits_or_discards() {
        let root = temp_dir("admit");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        let vol = state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();
        let s0 = vol.head.clone();

        let runner_discard = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("draft.txt", "discard-me")),
            fail_run: false,
        };
        let spec_discard = notes_spec("ws-discard", "b-discard", EgressClass::None);
        let out_discard = run_gated_workspace(
            &mut state,
            &runner_discard,
            &spec_discard,
            &[],
            CommitPolicy::Discard,
            Duration::from_secs(5),
        )
        .unwrap();
        match out_discard {
            WorkspaceOutcome::Discarded { diff, .. } => {
                assert_eq!(diff.len(), 1);
                assert_eq!(diff[0].kind, DiffKind::Added);
            }
            other => panic!("expected Discarded, got {other:?}"),
        }
        assert_eq!(state.status().unwrap().volumes[0].head, s0);
        assert!(state.status().unwrap().branches.is_empty());

        let runner_commit = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("kept.txt", "hello-alembic")),
            fail_run: false,
        };
        let spec_commit = notes_spec("ws-commit", "b-commit", EgressClass::None);
        let out_commit = run_gated_workspace(
            &mut state,
            &runner_commit,
            &spec_commit,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();
        match out_commit {
            WorkspaceOutcome::Committed {
                new_snapshot, diff, ..
            } => {
                assert_ne!(new_snapshot, s0);
                assert_eq!(diff.len(), 1);
                let body = fs::read_to_string(state.snapshot_path(&new_snapshot).join("kept.txt"))
                    .unwrap();
                assert_eq!(body, "hello-alembic");
            }
            other => panic!("expected Committed, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn runner_failure_discards_branch_and_releases_maint_lease() {
        let root = temp_dir("err-cleanup");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("ledger", StateVolumeMode::Exclusive)
            .unwrap();

        let runner = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: None,
            fail_run: true,
        };
        let spec = ledger_spec(
            "ws-fail",
            Some("bm-fail"),
            MountIntent::ExclusiveMaintenance,
        );
        let res = run_gated_workspace(
            &mut state,
            &runner,
            &spec,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        );
        assert!(res.is_err());

        let status = state.status().unwrap();
        assert!(status.branches.is_empty(), "branch must not leak on error");
        assert_eq!(
            status.volumes[0].lease,
            Lease::None,
            "Maint lease must be released on runner error"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exclusive_volume_enforces_authoritative_leases_even_if_caller_omits_them() {
        let root = temp_dir("exclusive-m2");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        let vol = state
            .init_volume("ledger", StateVolumeMode::Exclusive)
            .unwrap();
        let s0 = vol.head.clone();

        state
            .acquire_permanent_lease("ledger", "sqlite-svc")
            .unwrap();

        let runner = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("ledger.db", "mutated")),
            fail_run: false,
        };

        // Even with caller passing empty `active_leases`, Supervisor injects live lease and denies!
        let bad_commit = ledger_spec("ws-c", Some("bc"), MountIntent::BranchCommit);
        assert!(matches!(
            run_gated_workspace(
                &mut state,
                &runner,
                &bad_commit,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            )
            .unwrap(),
            WorkspaceOutcome::Denied(_)
        ));
        let bad_maint = ledger_spec("ws-m", Some("bm"), MountIntent::ExclusiveMaintenance);
        assert!(matches!(
            run_gated_workspace(
                &mut state,
                &runner,
                &bad_maint,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            )
            .unwrap(),
            WorkspaceOutcome::Denied(_)
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);

        // fork_discard succeeds while Permanent lease is held and leaves HEAD untouched.
        let fork_spec = ledger_spec("ws-fork", Some("bf"), MountIntent::ForkDiscard);
        assert!(matches!(
            run_gated_workspace(
                &mut state,
                &runner,
                &fork_spec,
                &[],
                CommitPolicy::Discard,
                Duration::from_secs(5),
            )
            .unwrap(),
            WorkspaceOutcome::Discarded { .. }
        ));
        assert_eq!(state.status().unwrap().volumes[0].head, s0);

        // Release Permanent lease -> exclusive_maintenance commits atomically via CAS.
        state
            .release_permanent_lease("ledger", "sqlite-svc")
            .unwrap();
        let maint_spec = ledger_spec("ws-maint", Some("bm2"), MountIntent::ExclusiveMaintenance);
        match run_gated_workspace(
            &mut state,
            &runner,
            &maint_spec,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap()
        {
            WorkspaceOutcome::Committed { new_snapshot, .. } => {
                assert_ne!(new_snapshot, s0);
                assert_eq!(state.status().unwrap().volumes[0].lease, Lease::None);
            }
            other => panic!("expected Committed, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn runtime_binding_fails_closed_before_branching_or_launching_vmm() {
        use alembic_gatekeeper::SecretSpec;

        let root = temp_dir("fail-closed-caps");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();

        let vault_path = root.join("vault.json");
        let mut vault = SecretVault::open(&vault_path, SecretVault::generate_key()).unwrap();
        vault
            .seal("api_token", "ws-sec", b"top-secret-token")
            .unwrap();
        vault
            .seal("other_secret", "other-svc", b"foreign-secret")
            .unwrap();

        let runner = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("should-not-exist.txt", "bad")),
            fail_run: false,
        };

        let mut sec_spec = notes_spec("ws-sec", "b-sec", EgressClass::None);
        sec_spec.secrets = vec![
            SecretSpec {
                id: "api_token".into(),
            },
            SecretSpec {
                id: "other_secret".into(),
            },
        ];
        sec_spec.workspace.secrets = vec!["api_token".into()];

        // 1. Missing vault fails closed before branching or launching VMM.
        let empty_rt = WorkspaceRuntime::default();
        assert!(matches!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner,
                &sec_spec,
                &empty_rt,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());

        // 2. Non-RAM mount fails closed before branching, touching VMM, or writing secret files.
        let non_ram = [
            Path::new(env!("CARGO_MANIFEST_DIR")),
            Path::new("/sys"),
            Path::new("/proc"),
        ]
        .into_iter()
        .find(|p| p.exists() && !is_ram_backed_mount(p))
        .expect("expected at least one non-RAM mount");
        let non_ram_rt = WorkspaceRuntime {
            secret_vault: Some((&vault, non_ram.to_path_buf())),
            ..WorkspaceRuntime::default()
        };
        assert!(matches!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner,
                &sec_spec,
                &non_ram_rt,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());

        // 3. Wrong consumer fails closed without leaving branches or secret dirs in /dev/shm.
        let shm_base = Path::new("/dev/shm");
        assert!(
            is_ram_backed_mount(shm_base),
            "/dev/shm must be RAM-backed tmpfs"
        );
        let test_shm = shm_base.join(format!(
            "alembic-test-shm-fc-{}-{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&test_shm).unwrap();
        let _shm_guard = RunDirGuard(test_shm.clone());

        let mut wrong_consumer_spec = sec_spec.clone();
        wrong_consumer_spec.workspace.secrets = vec!["other_secret".into()];
        let valid_shm_rt = WorkspaceRuntime {
            secret_vault: Some((&vault, test_shm.clone())),
            ..WorkspaceRuntime::default()
        };
        assert!(matches!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner,
                &wrong_consumer_spec,
                &valid_shm_rt,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());
        assert!(fs::read_dir(&test_shm).unwrap().next().is_none());

        // 4. Missing egress policy fails closed BEFORE secret injection, branching, or VMM launch.
        let mut missing_egress_spec = sec_spec.clone();
        missing_egress_spec.allowed_restricted_tainted_policies = vec!["missing-pol".into()];
        missing_egress_spec.workspace.egress = EgressClass::Restricted {
            policy_id: "missing-pol".into(),
        };
        assert!(matches!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner,
                &missing_egress_spec,
                &valid_shm_rt,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());
        assert!(fs::read_dir(&test_shm).unwrap().next().is_none());

        // 5. EgressClass::Unrestricted fails closed even if Gatekeeper admits a trusted+public spec.
        let mut unrestricted_spec = notes_spec("ws-unres", "b-unres", EgressClass::Unrestricted);
        unrestricted_spec.volumes[0].sensitivity = Sensitivity::Public;
        unrestricted_spec.workspace.integrity = Integrity::Trusted;
        assert!(matches!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner,
                &unrestricted_spec,
                &empty_rt,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());

        // 6. Legacy runner without run_with_caps fails closed and cleans up branch + RAM secrets.
        assert!(matches!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner,
                &sec_spec,
                &valid_shm_rt,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());
        assert!(fs::read_dir(&test_shm).unwrap().next().is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn runtime_wires_secrets_and_egress_1to1_and_cleans_up_on_exit_and_error() {
        use alembic_egress_proxy::AllowedTarget;
        use alembic_gatekeeper::SecretSpec;
        use std::io::{Read, Write};
        use std::net::{IpAddr, Ipv4Addr, TcpListener};
        use std::os::unix::net::UnixStream;
        use std::sync::Mutex;

        struct CapRunner {
            base_run_dir: PathBuf,
            origin_port: u16,
            fail_run: bool,
            seen_secret_dir: Mutex<Option<PathBuf>>,
            seen_run_dir: Mutex<Option<PathBuf>>,
        }

        impl EphemeralRunner for CapRunner {
            fn run(
                &self,
                _state_dir: &Path,
                _command: &[String],
                _timeout: Duration,
            ) -> Result<EphemeralResult> {
                unreachable!("capability runner expects run_with_caps_in_dir")
            }

            fn prepare_run_dir(&self) -> Result<Option<PathBuf>> {
                let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
                let dir = self.base_run_dir.join(format!("cap-run-{seq}"));
                DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
                Ok(Some(dir))
            }

            fn run_with_caps_in_dir(
                &self,
                run_dir: Option<&Path>,
                state_dir: &Path,
                secrets_dir: Option<&Path>,
                egress_vsock: Option<&EgressVsockBridge>,
                _command: &[String],
                _timeout: Duration,
            ) -> Result<EphemeralResult> {
                let sec_dir = secrets_dir.expect("expected secrets_dir");
                let rdir = run_dir.expect("expected preallocated run_dir");
                let bridge = egress_vsock.expect("expected egress_vsock");
                *self.seen_secret_dir.lock().unwrap() = Some(sec_dir.to_path_buf());
                *self.seen_run_dir.lock().unwrap() = Some(rdir.to_path_buf());

                assert!(bridge.cid >= 3);
                assert_eq!(bridge.host_vsock_port, 3128);
                assert_eq!(bridge.guest_local_port, 3128);

                // Verify exact declared secrets (0o400) and zero undeclared secrets.
                assert_eq!(fs::read(sec_dir.join("api_token")).unwrap(), b"tok-123");
                assert_eq!(fs::read(sec_dir.join("db_pass")).unwrap(), b"pw-456");
                assert_eq!(
                    fs::metadata(sec_dir.join("api_token"))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o400
                );
                assert!(!sec_dir.join("other_secret").exists());

                // Verify 0o600 egress proxy Unix socket is bound and enforcing policy.
                let sock_path = rdir.join("vsock.sock_3128");
                assert_eq!(
                    fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
                    0o600
                );

                let http_via_sock = |host: &str| -> String {
                    let mut s = UnixStream::connect(&sock_path).unwrap();
                    let req = format!(
                        "GET http://{host}:{}/ok HTTP/1.1\r\nHost: {host}:{}\r\nConnection: close\r\n\r\n",
                        self.origin_port, self.origin_port
                    );
                    s.write_all(req.as_bytes()).unwrap();
                    let mut resp = String::new();
                    s.read_to_string(&mut resp).unwrap();
                    resp
                };
                assert!(http_via_sock("allowed.example").contains("wired-ok"));
                assert!(http_via_sock("evil.example").contains("403 Forbidden"));

                if self.fail_run {
                    return Err(AlembicError::Vmm(VmmError::Timeout(Duration::from_secs(1))));
                }
                fs::write(state_dir.join("result.txt"), "wired-commit-ok\n")?;
                Ok(EphemeralResult {
                    exit_code: 0,
                    serial_log: "ok".into(),
                })
            }
        }

        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut s in origin.incoming().flatten() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nwired-ok",
                );
            }
        });

        let root = temp_dir("wired-1to1");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();

        let vault_path = root.join("vault.json");
        let mut vault = SecretVault::open(&vault_path, SecretVault::generate_key()).unwrap();
        vault.seal("api_token", "ws-wired", b"tok-123").unwrap();
        vault.seal("db_pass", "ws-wired", b"pw-456").unwrap();
        vault
            .seal("other_secret", "other-svc", b"never-leak")
            .unwrap();

        let test_shm = Path::new("/dev/shm").join(format!(
            "alembic-test-shm-wired-{}-{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&test_shm).unwrap();
        let _shm_guard = RunDirGuard(test_shm.clone());

        let mut egress_policies = BTreeMap::new();
        egress_policies.insert(
            "wired-pol".into(),
            EgressPolicy {
                policy_id: "wired-pol".into(),
                allowed_targets: vec![AllowedTarget {
                    host: "allowed.example".into(),
                    port: origin_port,
                    allow_connect: false,
                    force_tls: false,
                    auth_header: None,
                }],
            },
        );
        let runtime = WorkspaceRuntime {
            secret_vault: Some((&vault, test_shm.clone())),
            egress_policies,
            dns_resolver: Some(Arc::new(|_h: &str, _p: u16| {
                Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            })),
            extra_ca_pem: None,
            allow_private_ips_for_test: true,
            trusted_override_pubkeys: vec![],
        };

        let mut spec = notes_spec(
            "ws-wired",
            "b-wired",
            EgressClass::Restricted {
                policy_id: "wired-pol".into(),
            },
        );
        spec.secrets = vec![
            SecretSpec {
                id: "api_token".into(),
            },
            SecretSpec {
                id: "db_pass".into(),
            },
        ];
        spec.allowed_restricted_tainted_policies = vec!["wired-pol".into()];
        spec.workspace.secrets = vec!["api_token".into(), "db_pass".into()];

        // 1. Happy path: commits atomically and cleans up secrets dir + run_dir/socket.
        let runner_ok = CapRunner {
            base_run_dir: root.join("rt-ok"),
            origin_port,
            fail_run: false,
            seen_secret_dir: Mutex::new(None),
            seen_run_dir: Mutex::new(None),
        };
        let out = run_gated_workspace_with_runtime(
            &mut state,
            &runner_ok,
            &spec,
            &runtime,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();
        match out {
            WorkspaceOutcome::Committed { new_snapshot, .. } => {
                assert_eq!(
                    fs::read_to_string(state.snapshot_path(&new_snapshot).join("result.txt"))
                        .unwrap()
                        .trim(),
                    "wired-commit-ok"
                );
            }
            other => panic!("expected Committed, got {other:?}"),
        }
        assert!(
            !runner_ok
                .seen_secret_dir
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .exists()
        );
        assert!(
            !runner_ok
                .seen_run_dir
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .exists()
        );
        assert!(fs::read_dir(&test_shm).unwrap().next().is_none());

        // 2. Failure path: discards branch and cleans up secrets dir + run_dir/socket.
        let runner_err = CapRunner {
            base_run_dir: root.join("rt-err"),
            origin_port,
            fail_run: true,
            seen_secret_dir: Mutex::new(None),
            seen_run_dir: Mutex::new(None),
        };
        assert!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner_err,
                &spec,
                &runtime,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            )
            .is_err()
        );
        assert!(state.status().unwrap().branches.is_empty());
        assert!(
            !runner_err
                .seen_secret_dir
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .exists()
        );
        assert!(
            !runner_err
                .seen_run_dir
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .exists()
        );
        assert!(fs::read_dir(&test_shm).unwrap().next().is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unrelated_volume_leases_do_not_break_workspace_admission() {
        let root = temp_dir("unrelated-lease");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();
        let ledger = state
            .init_volume("ledger", StateVolumeMode::Exclusive)
            .unwrap();
        let other = state
            .init_volume("other", StateVolumeMode::Branchable)
            .unwrap();

        // Active leases on unrelated volumes must NOT be injected into a spec that only references `notes`.
        state
            .acquire_permanent_lease("ledger", "sqlite-svc")
            .unwrap();
        state
            .branch_rw_with_intent("other", &other.head, "other-b1", BranchIntent::Commit)
            .unwrap();
        let _ = ledger;

        let runner = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("ok.txt", "isolated")),
            fail_run: false,
        };
        let spec = notes_spec("ws-notes", "b-notes", EgressClass::None);
        let out = run_gated_workspace(
            &mut state,
            &runner,
            &spec,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(
            matches!(out, WorkspaceOutcome::Committed { .. }),
            "unrelated volume leases must not trigger UnknownVolume denial: {out:?}"
        );
        assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mismatched_volume_mode_in_spec_is_rejected_before_branching_or_launching() {
        let root = temp_dir("mode-mismatch");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("ledger", StateVolumeMode::Exclusive)
            .unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();

        let runner = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("spoof.txt", "bad")),
            fail_run: false,
        };

        // Claiming an Exclusive volume is Branchable must fail closed.
        let mut spoof_excl = ledger_spec("ws-spoof-excl", Some("b1"), MountIntent::BranchCommit);
        spoof_excl.volumes[0].mode = GateVolumeMode::Branchable;
        assert!(matches!(
            run_gated_workspace(
                &mut state,
                &runner,
                &spoof_excl,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));

        // Claiming a Branchable volume is Exclusive must also fail closed.
        let mut spoof_branch = notes_spec("ws-spoof-br", "b2", EgressClass::None);
        spoof_branch.volumes[0].mode = GateVolumeMode::Exclusive;
        assert!(matches!(
            run_gated_workspace(
                &mut state,
                &runner,
                &spoof_branch,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));

        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn signed_override_admitted_only_with_trusted_pubkey_in_runtime() {
        use alembic_egress_proxy::AllowedTarget;
        use alembic_gatekeeper::{OverrideGrant, decode_hex_array, sign_override_grant, spec_hash};

        struct OverrideRunner {
            calls: AtomicUsize,
        }

        impl EphemeralRunner for OverrideRunner {
            fn run(
                &self,
                _state_dir: &Path,
                _command: &[String],
                _timeout: Duration,
            ) -> Result<EphemeralResult> {
                unreachable!("expects run_with_caps")
            }

            fn run_with_caps(
                &self,
                state_dir: &Path,
                _secrets_dir: Option<&Path>,
                egress_vsock: Option<&EgressVsockBridge>,
                _command: &[String],
                _timeout: Duration,
            ) -> Result<EphemeralResult> {
                assert!(egress_vsock.is_some());
                self.calls.fetch_add(1, Ordering::SeqCst);
                fs::write(state_dir.join("override.txt"), "signed-ok")?;
                Ok(EphemeralResult {
                    exit_code: 0,
                    serial_log: "ok".into(),
                })
            }
        }

        let root = temp_dir("signed-override");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();

        let target_egress = EgressClass::Restricted {
            policy_id: "override-pol".into(),
        };
        // Untrusted + Sensitive + Restricted NOT in allowed_restricted_tainted_policies -> requires signed override.
        let mut spec = notes_spec("ws-override", "b-override", target_egress.clone());
        let signing_key = [0x77u8; 32];
        let signed = sign_override_grant(
            OverrideGrant {
                principal: "operator@alembic".into(),
                reason: "incident-triage".into(),
                spec_hash: spec_hash(&spec),
                target_egress,
                expires_at: current_epoch_s() + 3600,
                signer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            },
            &signing_key,
        );
        let pubkey = decode_hex_array::<32>(&signed.signer_pubkey_hex).unwrap();
        spec.override_grant = Some(signed);

        let mut egress_policies = BTreeMap::new();
        egress_policies.insert(
            "override-pol".into(),
            EgressPolicy {
                policy_id: "override-pol".into(),
                allowed_targets: vec![AllowedTarget {
                    host: "allowed.example".into(),
                    port: 443,
                    allow_connect: true,
                    force_tls: false,
                    auth_header: None,
                }],
            },
        );

        let runner = OverrideRunner {
            calls: AtomicUsize::new(0),
        };

        // 1. Without trusted_override_pubkeys, runtime fails closed (Denied).
        let untrusted_rt = WorkspaceRuntime {
            egress_policies: egress_policies.clone(),
            ..WorkspaceRuntime::default()
        };
        let denied = run_gated_workspace_with_runtime(
            &mut state,
            &runner,
            &spec,
            &untrusted_rt,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(matches!(denied, WorkspaceOutcome::Denied(_)));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);

        // 2. With matching trusted Ed25519 pubkey, override is admitted and committed.
        let trusted_rt = WorkspaceRuntime {
            egress_policies,
            trusted_override_pubkeys: vec![pubkey],
            ..WorkspaceRuntime::default()
        };
        let admitted = run_gated_workspace_with_runtime(
            &mut state,
            &runner,
            &spec,
            &trusted_rt,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(
            matches!(admitted, WorkspaceOutcome::Committed { .. }),
            "expected Committed with trusted override pubkey, got {admitted:?}"
        );
        assert_eq!(runner.calls.load(Ordering::SeqCst), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn workspace_attaches_branch_during_execution_and_detaches_on_success_and_error() {
        struct AttachAssertRunner {
            state_root: PathBuf,
            branch_id: &'static str,
            fail_run: bool,
        }

        impl EphemeralRunner for AttachAssertRunner {
            fn run(
                &self,
                state_dir: &Path,
                _command: &[String],
                _timeout: Duration,
            ) -> Result<EphemeralResult> {
                let mut probe = StateManager::open(&self.state_root, DirCopyDriver)?;
                let status = probe.status()?;
                let br = status
                    .branches
                    .iter()
                    .find(|b| b.id == self.branch_id)
                    .expect("branch must exist during runner execution");
                assert_eq!(br.attached_pid, Some(std::process::id()));
                assert!(matches!(
                    probe.commit_branch("notes", self.branch_id),
                    Err(StateError::BranchInUse { .. })
                ));
                assert!(matches!(
                    probe.discard_branch(self.branch_id),
                    Err(StateError::BranchInUse { .. })
                ));

                if self.fail_run {
                    return Err(AlembicError::Vmm(VmmError::Timeout(Duration::from_secs(1))));
                }
                fs::write(state_dir.join("attached.txt"), "ok")?;
                Ok(EphemeralResult {
                    exit_code: 0,
                    serial_log: "ok".into(),
                })
            }
        }

        let root = temp_dir("attach-lifecycle");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();

        let ok_runner = AttachAssertRunner {
            state_root: root.clone(),
            branch_id: "b-att-ok",
            fail_run: false,
        };
        let ok_spec = notes_spec("ws-att-ok", "b-att-ok", EgressClass::None);
        let out = run_gated_workspace(
            &mut state,
            &ok_runner,
            &ok_spec,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(matches!(out, WorkspaceOutcome::Committed { .. }));
        assert!(state.status().unwrap().branches.is_empty());

        let err_runner = AttachAssertRunner {
            state_root: root.clone(),
            branch_id: "b-att-err",
            fail_run: true,
        };
        let err_spec = notes_spec("ws-att-err", "b-att-err", EgressClass::None);
        assert!(
            run_gated_workspace(
                &mut state,
                &err_runner,
                &err_spec,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            )
            .is_err()
        );
        assert!(
            state.status().unwrap().branches.is_empty(),
            "branch must detach and discard cleanly even on runner error"
        );

        let _ = fs::remove_dir_all(&root);
    }

