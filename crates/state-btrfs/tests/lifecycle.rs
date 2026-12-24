#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use state_btrfs::{
    BranchIntent, DiffEntry, DiffKind, DirCopyDriver, Lease, StateError, StateManager, VolumeMode,
};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pureos-state-test-{}-{}-{}",
            std::process::id(),
            label,
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp root");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        fn make_writable(p: &Path) {
            if let Ok(meta) = fs::symlink_metadata(p) {
                if meta.file_type().is_symlink() {
                    return;
                }
                if meta.file_type().is_dir() {
                    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
                    if let Ok(rd) = fs::read_dir(p) {
                        for entry in rd.flatten() {
                            make_writable(&entry.path());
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
fn full_branch_edit_diff_and_atomic_cas_commit() {
    let tmp = TempRoot::new("lifecycle");
    let mut mgr = StateManager::open(tmp.path(), DirCopyDriver).expect("open");

    let vol = mgr
        .init_volume("repo", VolumeMode::Branchable)
        .expect("init");
    assert_eq!(vol.head, "repo-s0");

    // Seed initial files in branch 1 and commit.
    let b1 = mgr.branch_rw("repo", "repo-s0", "b1").expect("branch b1");
    fs::create_dir_all(b1.join("src")).expect("mkdir src");
    fs::write(b1.join("README.md"), b"hello world\n").expect("write readme");
    fs::write(b1.join("src/main.rs"), b"fn main() {}\n").expect("write main");
    fs::write(b1.join("obsolete.txt"), b"drop me").expect("write obsolete");
    fs::write(b1.join("same_len.txt"), b"aaaa").expect("write same_len");

    mgr.seal_ro("b1", "repo-s1").expect("seal b1");
    // Sealed snapshot must be read-only.
    let ro_err = fs::write(mgr.snapshot_path("repo-s1").join("illegal"), b"nope");
    assert!(ro_err.is_err(), "sealed snapshot must reject writes");

    let diff1 = mgr.diff("repo-s0", "repo-s1").expect("diff s0..s1");
    assert_eq!(
        diff1,
        vec![
            DiffEntry {
                kind: DiffKind::Added,
                path: "README.md".into(),
                old_size: None,
                new_size: Some(12),
            },
            DiffEntry {
                kind: DiffKind::Added,
                path: "obsolete.txt".into(),
                old_size: None,
                new_size: Some(7),
            },
            DiffEntry {
                kind: DiffKind::Added,
                path: "same_len.txt".into(),
                old_size: None,
                new_size: Some(4),
            },
            DiffEntry {
                kind: DiffKind::Added,
                path: "src/main.rs".into(),
                old_size: None,
                new_size: Some(13),
            },
        ]
    );

    mgr.cas_head("repo", "repo-s0", "repo-s1")
        .expect("cas s0->s1");

    // Branch 2: test Added, Modified (different size & same size), Deleted, and safe symlink.
    let b2 = mgr.branch_rw("repo", "repo-s1", "b2").expect("branch b2");
    fs::write(b2.join("README.md"), b"hello pureos!\n").expect("modify readme");
    fs::write(b2.join("same_len.txt"), b"bbbb").expect("modify same_len");
    fs::remove_file(b2.join("obsolete.txt")).expect("delete obsolete");
    fs::write(b2.join("new.txt"), b"fresh").expect("add new");
    // Host-escaping symlink must be reported as a symlink entry without reading target.
    symlink("/etc/passwd", b2.join("escape_link")).expect("create symlink");

    let live_diff = mgr.diff_branch("repo", "b2").expect("diff live b2");
    assert_eq!(
        live_diff,
        vec![
            DiffEntry {
                kind: DiffKind::Modified,
                path: "README.md".into(),
                old_size: Some(12),
                new_size: Some(14),
            },
            DiffEntry {
                kind: DiffKind::Added,
                path: "escape_link".into(),
                old_size: None,
                new_size: Some("/etc/passwd".len() as u64),
            },
            DiffEntry {
                kind: DiffKind::Added,
                path: "new.txt".into(),
                old_size: None,
                new_size: Some(5),
            },
            DiffEntry {
                kind: DiffKind::Deleted,
                path: "obsolete.txt".into(),
                old_size: Some(7),
                new_size: None,
            },
            DiffEntry {
                kind: DiffKind::Modified,
                path: "same_len.txt".into(),
                old_size: Some(4),
                new_size: Some(4),
            },
        ]
    );

    let s2 = mgr.commit_branch("repo", "b2").expect("commit b2");
    let status = mgr.status().expect("status");
    assert_eq!(status.volumes[0].head, s2);
    assert!(status.branches.is_empty());

    // snapshot_ro captures an immutable copy of current HEAD.
    let snap_copy = mgr.snapshot_ro("repo", "repo-backup").expect("snapshot_ro");
    assert_eq!(
        fs::read_to_string(snap_copy.join("new.txt")).expect("read"),
        "fresh"
    );
    assert!(mgr.diff(&s2, "repo-backup").expect("diff").is_empty());
}

#[test]
fn discard_branch_leaves_zero_drift() {
    let tmp = TempRoot::new("discard");
    let mut mgr = StateManager::open(tmp.path(), DirCopyDriver).expect("open");
    mgr.init_volume("cfg", VolumeMode::Branchable)
        .expect("init");

    let b = mgr.branch_rw("cfg", "cfg-s0", "ephem").expect("branch");
    fs::write(b.join("scratch.txt"), b"temporary").expect("write");
    assert!(b.exists());

    mgr.discard_branch("ephem").expect("discard");
    assert!(!b.exists(), "discarded branch directory must be removed");

    let status = mgr.status().expect("status");
    assert_eq!(status.volumes[0].head, "cfg-s0");
    assert!(status.branches.is_empty());
    assert_eq!(
        fs::read_dir(mgr.snapshot_path("cfg-s0"))
            .expect("read head")
            .count(),
        0,
        "HEAD snapshot must have zero drift"
    );
}

#[test]
fn concurrent_branchable_cas_conflict_retains_sealed_ro_snapshot() {
    let tmp = TempRoot::new("cas-conflict");
    let mut mgr = StateManager::open(tmp.path(), DirCopyDriver).expect("open");
    mgr.init_volume("docs", VolumeMode::Branchable)
        .expect("init");

    // Two concurrent branches from S0.
    let b1 = mgr.branch_rw("docs", "docs-s0", "ws1").expect("branch ws1");
    let b2 = mgr.branch_rw("docs", "docs-s0", "ws2").expect("branch ws2");
    fs::write(b1.join("a.txt"), b"from ws1").expect("write ws1");
    fs::write(b2.join("b.txt"), b"from ws2").expect("write ws2");

    // ws1 commits S0 -> S1 cleanly.
    mgr.seal_ro("ws1", "docs-s1").expect("seal ws1");
    mgr.cas_head("docs", "docs-s0", "docs-s1")
        .expect("ws1 cas succeeds");

    // ws2 seals S2 and attempts CAS S0 -> S2: must fail with CasConflict and retain S2 RO!
    mgr.seal_ro("ws2", "docs-s2").expect("seal ws2");
    let err = mgr
        .cas_head("docs", "docs-s0", "docs-s2")
        .expect_err("ws2 cas must conflict");

    match err {
        StateError::CasConflict(c) => {
            assert_eq!(c.volume, "docs");
            assert_eq!(c.expected_base, "docs-s0");
            assert_eq!(c.actual_head, "docs-s1");
            assert_eq!(c.retained_snap, "docs-s2");
        }
        other => panic!("expected CasConflict, got {other:?}"),
    }

    // HEAD stays at S1, S2 is retained RO on disk & in catalog for userspace reconciliation.
    let status = mgr.status().expect("status");
    assert_eq!(status.volumes[0].head, "docs-s1");
    assert!(status.branches.is_empty());
    let s2_meta = status
        .snapshots
        .iter()
        .find(|s| s.id == "docs-s2")
        .expect("conflicting snapshot must remain cataloged");
    assert!(s2_meta.retained_conflict);

    let s2_path = mgr.snapshot_path("docs-s2");
    assert_eq!(
        fs::read_to_string(s2_path.join("b.txt")).expect("read retained"),
        "from ws2"
    );
    assert!(
        fs::write(s2_path.join("mutate"), b"x").is_err(),
        "retained conflicting snapshot must remain read-only"
    );

    // Userspace reconciliation can inspect diff between current HEAD (S1) and retained S2.
    let reconcile_diff = mgr.diff("docs-s1", "docs-s2").expect("diff s1..s2");
    assert_eq!(reconcile_diff.len(), 2);
}

#[test]
fn crash_recovery_cleanup_preserves_head_and_retained_conflicts() {
    let tmp = TempRoot::new("crash-recovery");
    let mut mgr = StateManager::open(tmp.path(), DirCopyDriver).expect("open");
    mgr.init_volume("repo", VolumeMode::Branchable)
        .expect("init repo");
    mgr.init_volume("db", VolumeMode::Exclusive)
        .expect("init db");

    // Commit S1 on repo, plus create a retained CAS conflict S2.
    let b1 = mgr.branch_rw("repo", "repo-s0", "b1").expect("b1");
    let b2 = mgr.branch_rw("repo", "repo-s0", "b2").expect("b2");
    fs::write(b1.join("good.txt"), b"committed").expect("write");
    fs::write(b2.join("conflict.txt"), b"conflict").expect("write");
    mgr.seal_ro("b1", "repo-s1").expect("seal b1");
    mgr.cas_head("repo", "repo-s0", "repo-s1").expect("cas b1");
    mgr.seal_ro("b2", "repo-s2").expect("seal b2");
    assert!(matches!(
        mgr.cas_head("repo", "repo-s0", "repo-s2"),
        Err(StateError::CasConflict(_))
    ));

    // Simulate leaked state at crash time:
    // 1. Live uncommitted writable branch on repo.
    let leaked_rw = mgr.branch_rw("repo", "repo-s1", "leaked-rw").expect("rw");
    fs::write(leaked_rw.join("partial"), b"half").expect("write");
    // 2. Branch sealed mid-commit right before cas_head crashed.
    let mid_commit = mgr.branch_rw("repo", "repo-s1", "mid-commit").expect("mid");
    fs::write(mid_commit.join("uncommitted"), b"x").expect("write");
    mgr.seal_ro("mid-commit", "repo-mid-snap")
        .expect("seal mid");
    // 3. Leaked maintenance lease on exclusive db volume.
    let _maint = mgr
        .branch_rw_with_intent("db", "db-s0", "maint-1", BranchIntent::Maint)
        .expect("maint");
    // 4. Untracked orphan dirs (branch + uncatalogued mid-seal snap) + leftover catalog.json.tmp.
    fs::create_dir_all(tmp.path().join("branches/orphan-dir")).expect("orphan");
    fs::create_dir_all(tmp.path().join("snapshots/orphan-snap")).expect("orphan snap");
    fs::write(tmp.path().join("catalog.json.tmp"), b"{truncated").expect("tmp");

    // Reopen fresh (simulating reboot) and run boot-time cleanup.
    let mut booted = StateManager::open(tmp.path(), DirCopyDriver).expect("reopen");
    let report = booted.cleanup_uncommitted().expect("cleanup");
    assert_eq!(report.dropped_branches.len(), 3);
    assert_eq!(report.released_leases, vec!["db"]);
    assert_eq!(report.removed_orphans, vec!["orphan-dir", "orphan-snap"]);

    assert!(!tmp.path().join("catalog.json.tmp").exists());
    assert!(!booted.branch_path("leaked-rw").exists());
    assert!(!booted.snapshot_path("repo-mid-snap").exists());
    assert!(!booted.snapshot_path("orphan-snap").exists());
    assert!(booted.snapshot_path("repo-s2").exists());

    let status = booted.status().expect("status");
    assert!(status.branches.is_empty());
    let repo_vol = status.volumes.iter().find(|v| v.name == "repo").unwrap();
    let db_vol = status.volumes.iter().find(|v| v.name == "db").unwrap();
    assert_eq!(repo_vol.head, "repo-s1");
    assert_eq!(db_vol.head, "db-s0");
    assert_eq!(db_vol.lease, Lease::None);
    assert_eq!(
        fs::read_to_string(booted.snapshot_path("repo-s1").join("good.txt")).unwrap(),
        "committed"
    );
}

#[test]
fn exclusive_volume_lease_enforcement() {
    let tmp = TempRoot::new("exclusive");
    let mut mgr = StateManager::open(tmp.path(), DirCopyDriver).expect("open");
    mgr.init_volume("pgdata", VolumeMode::Exclusive)
        .expect("init pgdata");

    // Rejects branch_commit (default branch_rw) on Exclusive volume.
    assert!(matches!(
        mgr.branch_rw("pgdata", "pgdata-s0", "bad-commit"),
        Err(StateError::PolicyViolation(_))
    ));

    // Permanent lease blocks exclusive maintenance.
    mgr.acquire_permanent_lease("pgdata", "postgres-svc")
        .expect("acquire permanent");
    assert!(matches!(
        mgr.branch_rw_with_intent("pgdata", "pgdata-s0", "m0", BranchIntent::Maint),
        Err(StateError::LeaseConflict { .. })
    ));

    // Lock-free fork_discard IS allowed while permanent lease is held, but cannot commit.
    let dry_run = mgr
        .branch_rw_with_intent("pgdata", "pgdata-s0", "dry-run", BranchIntent::Discard)
        .expect("fork_discard allowed");
    fs::write(dry_run.join("trial.sql"), b"SELECT 1;").expect("write");
    assert!(matches!(
        mgr.commit_branch("pgdata", "dry-run"),
        Err(StateError::PolicyViolation(_))
    ));
    mgr.discard_branch("dry-run").expect("discard dry-run");

    // Release permanent lease; now a single exclusive maintenance branch is allowed.
    mgr.release_permanent_lease("pgdata", "postgres-svc")
        .expect("release permanent");
    let m1 = mgr
        .branch_rw_with_intent("pgdata", "pgdata-s0", "maint-1", BranchIntent::Maint)
        .expect("acquire maint-1");
    fs::write(m1.join("pg_version"), b"17\n").expect("migrate");

    // Second concurrent maintenance lease MUST be rejected.
    assert!(matches!(
        mgr.branch_rw_with_intent("pgdata", "pgdata-s0", "maint-2", BranchIntent::Maint),
        Err(StateError::LeaseConflict { .. })
    ));
    // Re-acquiring permanent lease while maintenance is active MUST be rejected.
    assert!(matches!(
        mgr.acquire_permanent_lease("pgdata", "postgres-svc"),
        Err(StateError::LeaseConflict { .. })
    ));

    // Commit maintenance branch atomically advances HEAD and releases lease.
    let new_head = mgr
        .commit_branch("pgdata", "maint-1")
        .expect("commit maint-1");
    let status = mgr.status().expect("status");
    assert_eq!(status.volumes[0].head, new_head);
    assert_eq!(status.volumes[0].lease, Lease::None);
}

#[test]
fn rejects_path_traversal_ids() {
    let tmp = TempRoot::new("id-validation");
    let mut mgr = StateManager::open(tmp.path(), DirCopyDriver).expect("open");
    for bad in ["", "../escape", "a/b", ".hidden", "foo..bar"] {
        assert!(
            matches!(
                mgr.init_volume(bad, VolumeMode::Branchable),
                Err(StateError::InvalidId(_))
            ),
            "expected InvalidId for {bad:?}"
        );
    }
}

#[test]
fn cli_end_to_end_lifecycle() {
    let tmp = TempRoot::new("cli");
    let bin = env!("CARGO_BIN_EXE_pureos-state");
    let root = tmp.path().to_str().expect("utf8 path");

    let run = |args: &[&str]| -> String {
        let out = Command::new(bin)
            .args(["--root", root, "--driver", "dir"])
            .args(args)
            .output()
            .expect("spawn pureos-state");
        assert!(
            out.status.success(),
            "pureos-state {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("utf8 stdout")
    };

    run(&["init-vol", "app", "--mode", "branchable"]);
    let branch_dir = run(&["branch", "app", "ws-1"]).trim().to_string();
    fs::write(Path::new(&branch_dir).join("hello.txt"), b"world").expect("write");

    let diff_json = run(&["diff", "app", "ws-1"]);
    let diffs: Vec<DiffEntry> = serde_json::from_str(&diff_json).expect("parse diff json");
    assert_eq!(diffs.len(), 1);
    assert_eq!(diffs[0].kind, DiffKind::Added);
    assert_eq!(diffs[0].path, "hello.txt");

    let committed_snap = run(&["commit", "app", "ws-1"]).trim().to_string();
    assert_eq!(committed_snap, "app-ws-1");

    run(&["branch", "app", "ws-discard"]);
    run(&["discard", "app", "ws-discard"]);

    let status_json = run(&["status"]);
    let status: state_btrfs::StatusReport =
        serde_json::from_str(&status_json).expect("parse status json");
    assert_eq!(status.volumes.len(), 1);
    assert_eq!(status.volumes[0].head, "app-ws-1");
    assert!(status.branches.is_empty());
}
