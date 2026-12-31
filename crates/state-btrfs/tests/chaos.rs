use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use state_btrfs::{
    BranchIntent, CoWDriver, DirCopyDriver, StateError, StateManager, VolumeMode,
    build_btrfs_qgroup_destroy_args, build_btrfs_quota_args, build_btrfs_quota_enable_args,
    build_btrfs_quota_enable_simple_args, parse_subvol_id,
};

struct TempRoot(PathBuf);
impl TempRoot {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "alembic-chaos-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = state_btrfs::DirCopyDriver;
        // Make RO snapshots writable before cleaning up temp dir.
        fn make_writable(p: &std::path::Path) {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::symlink_metadata(p) {
                if meta.file_type().is_dir() {
                    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
                    if let Ok(rd) = fs::read_dir(p) {
                        for e in rd.flatten() {
                            make_writable(&e.path());
                        }
                    }
                } else if meta.file_type().is_file() {
                    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
                }
            }
        }
        make_writable(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn concurrent_10_way_cas_stress_exactly_one_wins() {
    let tmp = TempRoot::new("cas-10way");
    let mut mgr = StateManager::open(&tmp.0, DirCopyDriver).unwrap();
    mgr.init_volume("notes", VolumeMode::Branchable).unwrap();

    // Create 10 branches off notes-s0 first.
    let mut branches = Vec::new();
    for i in 0..10 {
        let bid = format!("ws-{i}");
        let dir = mgr.branch_rw("notes", "notes-s0", &bid).unwrap();
        fs::write(dir.join(format!("worker-{i}.txt")), format!("data-{i}")).unwrap();
        branches.push(bid);
    }

    let barrier = Arc::new(Barrier::new(10));
    let mut handles = Vec::new();
    for bid in branches {
        let root = tmp.0.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut m = StateManager::open(&root, DirCopyDriver).unwrap();
            b.wait();
            m.commit_branch("notes", &bid)
        }));
    }

    let mut wins = 0usize;
    let mut conflicts = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(_) => wins += 1,
            Err(StateError::CasConflict(_)) => conflicts += 1,
            Err(other) => panic!("unexpected error in 10-way CAS race: {other}"),
        }
    }

    assert_eq!(wins, 1, "exactly one writer must win CAS");
    assert_eq!(conflicts, 9, "other 9 writers must get CasConflict");

    let status = mgr.status().unwrap();
    assert!(status.branches.is_empty());
    let retained = status
        .snapshots
        .iter()
        .filter(|s| s.retained_conflict)
        .count();
    assert_eq!(
        retained, 9,
        "all 9 conflicting snapshots must be retained RO"
    );
}

#[test]
fn rejects_hostile_deep_directory_dos() {
    let tmp = TempRoot::new("deep-dir");
    let mut mgr = StateManager::open(&tmp.0, DirCopyDriver).unwrap();
    mgr.init_volume("notes", VolumeMode::Branchable).unwrap();
    let b = mgr.branch_rw("notes", "notes-s0", "ws-deep").unwrap();

    let mut cur = b.clone();
    for i in 0..70 {
        cur = cur.join(format!("d{i}"));
        fs::create_dir(&cur).unwrap();
    }

    assert!(
        mgr.diff_branch("notes", "ws-deep").is_err(),
        "deep directory DoS must fail cleanly"
    );
    assert!(
        mgr.commit_branch("notes", "ws-deep").is_err(),
        "deep directory DoS must not seal/commit"
    );
    mgr.discard_branch("ws-deep").unwrap();
}

#[test]
fn handles_large_sparse_file_and_hardlinks_quickly() {
    let tmp = TempRoot::new("sparse-hardlink");
    let mut mgr = StateManager::open(&tmp.0, DirCopyDriver).unwrap();
    mgr.init_volume("notes", VolumeMode::Branchable).unwrap();

    // Seed a 128 MiB sparse file in S1.
    let b0 = mgr.branch_rw("notes", "notes-s0", "seed").unwrap();
    let f = File::create(b0.join("sparse.bin")).unwrap();
    f.set_len(128 * 1024 * 1024).unwrap();
    drop(f);
    fs::write(b0.join("orig.txt"), b"hello").unwrap();
    fs::hard_link(b0.join("orig.txt"), b0.join("link.txt")).unwrap();
    let s1 = mgr.commit_branch("notes", "seed").unwrap();

    // Branch from S1 and diff: must finish well under 2 seconds (never reading 128 MiB).
    let _b1 = mgr.branch_rw("notes", &s1, "ws-sparse").unwrap();
    let t0 = Instant::now();
    let diffs = mgr.diff_branch("notes", "ws-sparse").unwrap();
    assert!(
        t0.elapsed().as_secs() < 2,
        "diff on 128 MiB sparse file took too long: {:?}",
        t0.elapsed()
    );
    assert!(
        diffs.iter().any(|d| d.path == "sparse.bin"),
        "conservative large-file diff must flag >64MiB file rather than silently skipping"
    );
    mgr.discard_branch("ws-sparse").unwrap();
}

#[derive(Default)]
struct QuotaLog {
    enabled_roots: Vec<PathBuf>,
    subvol_quotas: Vec<(PathBuf, u64)>,
    fail_quota: bool,
}

#[derive(Clone)]
struct MockQuotaDriver {
    inner: DirCopyDriver,
    log: Arc<Mutex<QuotaLog>>,
}

impl CoWDriver for MockQuotaDriver {
    fn create_subvol(&self, path: &Path) -> state_btrfs::Result<()> {
        self.inner.create_subvol(path)
    }

    fn snapshot(&self, src: &Path, dst: &Path, readonly: bool) -> state_btrfs::Result<()> {
        self.inner.snapshot(src, dst, readonly)
    }

    fn seal_ro(&self, path: &Path) -> state_btrfs::Result<()> {
        self.inner.seal_ro(path)
    }

    fn delete_subvol(&self, root: &Path, path: &Path) -> state_btrfs::Result<()> {
        self.inner.delete_subvol(root, path)
    }

    fn enable_quota(&self, root: &Path) -> state_btrfs::Result<()> {
        self.log
            .lock()
            .unwrap()
            .enabled_roots
            .push(root.to_path_buf());
        Ok(())
    }

    fn set_subvol_quota(&self, subvol: &Path, max_bytes: u64) -> state_btrfs::Result<()> {
        let mut guard = self.log.lock().unwrap();
        if guard.fail_quota {
            return Err(StateError::Driver("simulated qgroup failure".into()));
        }
        guard.subvol_quotas.push((subvol.to_path_buf(), max_bytes));
        Ok(())
    }
}

#[test]
fn applies_branch_quota_to_every_writable_branch_and_formats_btrfs_args() {
    assert_eq!(
        build_btrfs_quota_enable_args(Path::new("/var/lib/alembic")),
        vec!["quota", "enable", "/var/lib/alembic"]
    );
    assert_eq!(
        build_btrfs_quota_enable_simple_args(Path::new("/var/lib/alembic")),
        vec!["quota", "enable", "-s", "/var/lib/alembic"]
    );
    assert_eq!(
        build_btrfs_qgroup_destroy_args("0/259", Path::new("/var/lib/alembic/branches")),
        vec!["qgroup", "destroy", "0/259", "/var/lib/alembic/branches"]
    );
    assert_eq!(
        build_btrfs_quota_args(Path::new("/var/lib/alembic/branches/ws-1"), 67_108_864),
        vec![
            "qgroup",
            "limit",
            "67108864",
            "/var/lib/alembic/branches/ws-1"
        ]
    );
    let sample_show = "\
branches/ws-1
\tName: \t\t\tws-1
\tUUID: \t\t\t11111111-2222-3333-4444-555555555555
\tParent UUID: \t\t-
\tSubvolume ID: \t\t259
\tGeneration: \t\t42
\tParent ID: \t\t5
";
    assert_eq!(parse_subvol_id(sample_show), Some(259));
    assert_eq!(parse_subvol_id("Name: ws-1\nFlags: -\n"), None);
    assert_eq!(parse_subvol_id("\tSubvolume ID: not-a-number\n"), None);

    let tmp = TempRoot::new("branch-quota");
    let log = Arc::new(Mutex::new(QuotaLog::default()));
    let driver = MockQuotaDriver {
        inner: DirCopyDriver,
        log: Arc::clone(&log),
    };

    let mut mgr = StateManager::open(&tmp.0, driver).unwrap();
    mgr.init_volume("notes", VolumeMode::Branchable).unwrap();
    mgr.init_volume("ledger", VolumeMode::Exclusive).unwrap();

    // Without branch quota configured, branching makes zero quota calls.
    let _b_unquoted = mgr.branch_rw("notes", "notes-s0", "ws-unquoted").unwrap();
    {
        let guard = log.lock().unwrap();
        assert!(guard.enabled_roots.is_empty());
        assert!(guard.subvol_quotas.is_empty());
    }
    mgr.discard_branch("ws-unquoted").unwrap();

    // Configure 64 MiB branch quota and verify every writable branch receives it.
    const QUOTA_BYTES: u64 = 64 * 1024 * 1024;
    mgr.set_branch_quota(Some(QUOTA_BYTES));

    let b_commit = mgr.branch_rw("notes", "notes-s0", "ws-commit").unwrap();
    let b_discard = mgr
        .branch_rw_with_intent("notes", "notes-s0", "ws-discard", BranchIntent::Discard)
        .unwrap();
    let b_maint = mgr
        .branch_rw_with_intent("ledger", "ledger-s0", "ws-maint", BranchIntent::Maint)
        .unwrap();

    {
        let guard = log.lock().unwrap();
        assert_eq!(
            guard.enabled_roots,
            vec![tmp.0.clone(), tmp.0.clone(), tmp.0.clone()]
        );
        assert_eq!(
            guard.subvol_quotas,
            vec![
                (b_commit.clone(), QUOTA_BYTES),
                (b_discard.clone(), QUOTA_BYTES),
                (b_maint.clone(), QUOTA_BYTES),
            ]
        );
    }

    mgr.discard_branch("ws-commit").unwrap();
    mgr.discard_branch("ws-discard").unwrap();
    mgr.discard_branch("ws-maint").unwrap();

    // Fail-closed: if setting qgroup limit fails, no orphan branch directory or catalog entry survives.
    log.lock().unwrap().fail_quota = true;
    let err = mgr.branch_rw("notes", "notes-s0", "ws-fail").unwrap_err();
    assert!(matches!(err, StateError::Driver(_)));
    assert!(!mgr.branch_path("ws-fail").exists());
    assert!(mgr.status().unwrap().branches.is_empty());
}

#[test]
fn stale_catalog_lock_from_dead_pid_recovers_cleanly() {
    let tmp = TempRoot::new("stale-catalog-lock");
    let mut mgr = StateManager::open(&tmp.0, DirCopyDriver).unwrap();
    let lock_path = tmp.0.join("state.lock");
    fs::write(&lock_path, b"99999999\n").unwrap();

    let t0 = Instant::now();
    mgr.init_volume("notes", VolumeMode::Branchable).unwrap();
    assert!(
        t0.elapsed().as_secs() < 2,
        "stale state.lock recovery should not wait for 5s lock timeout"
    );
    // Persistent flock lockfile stays on disk (never unlinked).
    assert!(lock_path.exists());

    // Also verify branch + commit succeeds with persistent flock file.
    let dir = mgr.branch_rw("notes", "notes-s0", "ws-1").unwrap();
    fs::write(dir.join("ok.txt"), b"ok\n").unwrap();
    let snap = mgr.commit_branch("notes", "ws-1").unwrap();
    assert!(!snap.is_empty());
    assert!(lock_path.exists());
}

#[test]
fn single_store_prevents_catalog_policy_split_brain_across_crashes() {
    use alembic_gatekeeper::{Integrity, Sensitivity};

    let tmp = TempRoot::new("single-store-crash");
    let mut mgr = StateManager::open(&tmp.0, DirCopyDriver).unwrap();
    mgr.init_volume_with_policy(
        "repo",
        VolumeMode::Branchable,
        Sensitivity::Sensitive,
        Integrity::Trusted,
    )
    .unwrap();
    // Simulate leftover truncated tmp file from crash mid-commit.
    fs::write(tmp.0.join("state.json.tmp.99999.0"), b"{truncated").unwrap();
    assert!(tmp.0.join("state.json").exists());
    assert!(!tmp.0.join("host_policy.json").exists());

    let b1 = mgr
        .branch_rw_with_meta(
            "repo",
            "repo-s0",
            "ws-tainted",
            BranchIntent::Commit,
            true,
            true,
        )
        .unwrap();
    fs::write(b1.join("patch.txt"), b"untrusted\n").unwrap();
    let (s1, tainted) = mgr
        .commit_branch_with_policy("repo", "ws-tainted", false)
        .unwrap();
    assert!(tainted);

    // Simulate power cut + recovery on reopen.
    let mut reopened = StateManager::open(&tmp.0, DirCopyDriver).unwrap();
    reopened.cleanup_uncommitted().unwrap();
    assert!(!tmp.0.join("state.json.tmp.99999.0").exists());
    let status = reopened.status().unwrap();
    let policy = reopened.policy().unwrap();
    assert_eq!(status.volumes[0].head, s1);
    let pv = policy.volumes.iter().find(|v| v.id == "repo").unwrap();
    assert_eq!(pv.integrity, Integrity::Untrusted);

    // Rewind back to clean s0, mark Trusted, then rewind onto tainted s1 -> atomically flips Untrusted.
    reopened
        .rewind_volume_with_policy("repo", "repo-s0")
        .unwrap();
    reopened
        .update_policy(|p| p.set_volume_labels("repo", Sensitivity::Sensitive, Integrity::Trusted))
        .unwrap();
    reopened.rewind_volume_with_policy("repo", &s1).unwrap();
    let policy_after = reopened.policy().unwrap();
    assert_eq!(
        policy_after
            .volumes
            .iter()
            .find(|v| v.id == "repo")
            .unwrap()
            .integrity,
        Integrity::Untrusted
    );
    for vol in &reopened.status().unwrap().volumes {
        assert!(policy_after.volumes.iter().any(|p| p.id == vol.name));
    }
}

#[test]
fn cas_conflict_on_tainted_branch_preserves_host_policy_integrity() {
    use alembic_gatekeeper::{Integrity, Sensitivity};

    let tmp = TempRoot::new("cas-conflict-taint");
    let mut mgr = StateManager::open(&tmp.0, DirCopyDriver).unwrap();
    mgr.init_volume_with_policy(
        "repo",
        VolumeMode::Branchable,
        Sensitivity::Sensitive,
        Integrity::Trusted,
    )
    .unwrap();

    let b_tainted = mgr
        .branch_rw_with_meta(
            "repo",
            "repo-s0",
            "ws-tainted",
            BranchIntent::Commit,
            true,
            true,
        )
        .unwrap();
    fs::write(b_tainted.join("a.txt"), b"tainted").unwrap();

    // Competing clean commit advances HEAD first.
    let b_clean = mgr
        .branch_rw_with_meta(
            "repo",
            "repo-s0",
            "ws-clean",
            BranchIntent::Commit,
            false,
            false,
        )
        .unwrap();
    fs::write(b_clean.join("b.txt"), b"clean").unwrap();
    mgr.commit_branch_with_policy("repo", "ws-clean", false)
        .unwrap();

    // Tainted commit hits CasConflict: HEAD did not move, so HostPolicy integrity must stay Trusted.
    let err = mgr
        .commit_branch_with_policy("repo", "ws-tainted", false)
        .unwrap_err();
    assert!(matches!(err, StateError::CasConflict(_)));
    let policy = mgr.policy().unwrap();
    assert_eq!(
        policy
            .volumes
            .iter()
            .find(|v| v.id == "repo")
            .unwrap()
            .integrity,
        Integrity::Trusted
    );
}

#[test]
fn crash_interruption_matrix_across_import_branch_commit_and_rewind() {
    use alembic_gatekeeper::{Integrity, Sensitivity};

    let tmp = TempRoot::new("crash-matrix");
    let mut mgr = StateManager::open(&tmp.0, DirCopyDriver).unwrap();
    mgr.init_volume_with_policy(
        "repo",
        VolumeMode::Branchable,
        Sensitivity::Sensitive,
        Integrity::Trusted,
    )
    .unwrap();
    mgr.init_volume_with_policy(
        "other",
        VolumeMode::Exclusive,
        Sensitivity::Public,
        Integrity::Trusted,
    )
    .unwrap();

    let plant_crash_debris = |root: &Path| {
        fs::write(root.join("state.json.tmp.999999"), b"{truncated-json").unwrap();
        fs::write(root.join("state.json.lock"), b"999999\n").unwrap();
    };

    // 1. Interrupted import staging: partial files left in staging/imp-* are swept cleanly.
    let staged = mgr.prepare_import_staging("repo").unwrap();
    fs::write(staged.join("partial.bin"), b"half-written").unwrap();
    plant_crash_debris(&tmp.0);
    let report = mgr.cleanup_uncommitted().unwrap();
    assert!(!staged.exists(), "orphaned staging dir must be swept");
    assert!(report.dropped_branches.is_empty());
    assert_eq!(
        mgr.status()
            .unwrap()
            .volumes
            .iter()
            .find(|v| v.name == "repo")
            .unwrap()
            .head,
        "repo-s0"
    );

    // 2. Crash debris before import_dir recovers cleanly.
    let import_src = tmp.0.join("import-src");
    fs::create_dir_all(&import_src).unwrap();
    fs::write(import_src.join("a.txt"), b"v1").unwrap();
    plant_crash_debris(&tmp.0);
    let snap1 = mgr.import_dir("repo", &import_src).unwrap();
    assert_eq!(
        mgr.status()
            .unwrap()
            .volumes
            .iter()
            .find(|v| v.name == "repo")
            .unwrap()
            .head,
        snap1
    );

    // 3. Crash debris before branch_rw and commit_branch recovers cleanly.
    plant_crash_debris(&tmp.0);
    let b1 = mgr
        .branch_rw_with_intent("repo", &snap1, "b1", BranchIntent::Commit)
        .unwrap();
    fs::write(b1.join("b.txt"), b"v2").unwrap();
    plant_crash_debris(&tmp.0);
    let snap2 = mgr.commit_branch("repo", "b1").unwrap();
    assert_eq!(
        mgr.status()
            .unwrap()
            .volumes
            .iter()
            .find(|v| v.name == "repo")
            .unwrap()
            .head,
        snap2
    );

    // 4. Mid-commit crash after seal_ro (before cas_head): cleanup removes uncommitted sealed snap
    // while preserving HEAD and previously retained conflict snapshots.
    let b_ret = mgr
        .branch_rw_with_intent("repo", &snap1, "b-ret", BranchIntent::Commit)
        .unwrap();
    fs::write(b_ret.join("c.txt"), b"conflict").unwrap();
    mgr.seal_ro("b-ret", "snap-retained").unwrap();
    assert!(matches!(
        mgr.cas_head("repo", &snap1, "snap-retained"),
        Err(StateError::CasConflict(_))
    ));

    let b_mid = mgr
        .branch_rw_with_intent("repo", &snap2, "b-mid", BranchIntent::Commit)
        .unwrap();
    fs::write(b_mid.join("d.txt"), b"uncommitted").unwrap();
    mgr.seal_ro("b-mid", "snap-mid").unwrap();
    plant_crash_debris(&tmp.0);
    mgr.cleanup_uncommitted().unwrap();
    let st = mgr.status().unwrap();
    assert_eq!(
        st.volumes.iter().find(|v| v.name == "repo").unwrap().head,
        snap2
    );
    assert!(
        !st.snapshots.iter().any(|s| s.id == "snap-mid"),
        "uncommitted sealed snapshot must be dropped"
    );
    assert!(
        st.snapshots
            .iter()
            .any(|s| s.id == "snap-retained" && s.retained_conflict),
        "retained conflict snapshot must survive cleanup"
    );

    // 5. Dead vs. live attached_pid across branch/commit/discard.
    let b_pid = mgr
        .branch_rw_with_intent("repo", &snap2, "b-pid", BranchIntent::Commit)
        .unwrap();
    fs::write(b_pid.join("e.txt"), b"pid").unwrap();
    mgr.attach_branch("b-pid", std::process::id()).unwrap();
    assert!(matches!(
        mgr.commit_branch("repo", "b-pid"),
        Err(StateError::BranchInUse { .. })
    ));
    assert!(matches!(
        mgr.discard_branch("b-pid"),
        Err(StateError::BranchInUse { .. })
    ));
    mgr.detach_branch("b-pid").unwrap();
    // Simulate dead PID (999999) recorded in catalog.
    mgr.attach_branch("b-pid", 999_999).unwrap();
    mgr.discard_branch("b-pid").unwrap();

    // 6. Failed rewind_volume leaves state.json byte-for-byte unchanged.
    mgr.acquire_permanent_lease("other", "svc-a").unwrap();
    let state_path = tmp.0.join("state.json");
    let before = fs::read(&state_path).unwrap();
    assert!(matches!(
        mgr.rewind_volume("other", "other-s0"),
        Err(StateError::LeaseConflict { .. })
    ));
    assert!(matches!(
        mgr.rewind_volume("repo", "other-s0"),
        Err(StateError::PolicyViolation(_))
    ));
    assert!(matches!(
        mgr.rewind_volume("repo", "nonexistent-snap"),
        Err(StateError::NotFound(_))
    ));
    assert_eq!(fs::read(&state_path).unwrap(), before);

    // Rewind succeeds cleanly after crash debris.
    plant_crash_debris(&tmp.0);
    let rewound = mgr.rewind_volume("repo", &snap1).unwrap();
    assert_eq!(rewound.head, snap1);
}
