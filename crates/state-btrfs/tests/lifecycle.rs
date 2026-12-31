#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use state_btrfs::{
    BranchIntent, DiffEntry, DiffKind, DirCopyDriver, Lease, StateError, StateManager, VolumeMode,
    find_hostile_entries, read_file_no_follow,
};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alembic-state-test-{}-{}-{}",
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
    fs::write(b2.join("README.md"), b"hello alembic!\n").expect("modify readme");
    fs::write(b2.join("same_len.txt"), b"bbbb").expect("modify same_len");
    fs::remove_file(b2.join("obsolete.txt")).expect("delete obsolete");
    fs::write(b2.join("new.txt"), b"fresh").expect("add new");
    // Host-escaping symlink must be reported by diff without following target,
    // and rejected by commit_branch until removed.
    symlink("/etc/passwd", b2.join("escape_link")).expect("create symlink");

    let live_diff = mgr.diff_branch("repo", "b2").expect("diff live b2");
    assert_eq!(
        live_diff,
        vec![
            DiffEntry {
                kind: DiffKind::Modified,
                path: "README.md".into(),
                old_size: Some(12),
                new_size: Some(15),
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

    assert!(
        matches!(
            mgr.commit_branch("repo", "b2"),
            Err(StateError::PolicyViolation(_))
        ),
        "absolute symlink must be rejected on commit"
    );
    fs::remove_file(b2.join("escape_link")).expect("remove hostile symlink");
    symlink("new.txt", b2.join("latest")).expect("create benign relative symlink");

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
    // 4. Untracked orphan dirs (branch + uncatalogued mid-seal snap) + leftover state.json.tmp.
    fs::create_dir_all(tmp.path().join("branches/orphan-dir")).expect("orphan");
    fs::create_dir_all(tmp.path().join("snapshots/orphan-snap")).expect("orphan snap");
    fs::write(tmp.path().join("state.json.tmp"), b"{truncated").expect("tmp");

    // Reopen fresh (simulating reboot) and run boot-time cleanup.
    let mut booted = StateManager::open(tmp.path(), DirCopyDriver).expect("reopen");
    let report = booted.cleanup_uncommitted().expect("cleanup");
    assert_eq!(report.dropped_branches.len(), 3);
    assert_eq!(report.released_leases, vec!["db"]);
    assert_eq!(report.removed_orphans, vec!["orphan-dir", "orphan-snap"]);

    assert!(!tmp.path().join("state.json.tmp").exists());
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
    let bin = env!("CARGO_BIN_EXE_alembic-state");
    let root = tmp.path().to_str().expect("utf8 path");

    let run = |args: &[&str]| -> String {
        let out = Command::new(bin)
            .args(["--root", root, "--driver", "dir"])
            .args(args)
            .output()
            .expect("spawn alembic-state");
        assert!(
            out.status.success(),
            "alembic-state {:?} failed: {}",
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

#[test]
fn rejects_hostile_fifo_socket_and_setuid_on_seal() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let tmp = TempRoot::new("hostile-entries");
    let mut mgr = StateManager::open(tmp.path(), DirCopyDriver).expect("open");
    mgr.init_volume("notes", VolumeMode::Branchable)
        .expect("init");

    // 1. Hostile FIFO planted inside guest branch must surface in diff AND fail on seal/commit.
    let b1 = mgr
        .branch_rw("notes", "notes-s0", "ws-fifo")
        .expect("branch");
    let fifo_path = b1.join("evil.fifo");
    let mk = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("run mkfifo");
    assert!(mk.success(), "mkfifo failed");

    let diffs = mgr.diff_branch("notes", "ws-fifo").expect("diff");
    assert!(
        diffs
            .iter()
            .any(|d| d.path == "evil.fifo" && d.kind == DiffKind::Added),
        "diff must never hide FIFO: {diffs:?}"
    );
    let err = mgr
        .commit_branch("notes", "ws-fifo")
        .expect_err("fifo must fail");
    assert!(matches!(err, StateError::PolicyViolation(_)));
    mgr.discard_branch("ws-fifo").expect("discard");

    // 2. Hostile Unix domain socket planted inside guest branch must also surface and fail seal.
    let b2 = mgr
        .branch_rw("notes", "notes-s0", "ws-sock")
        .expect("branch");
    let sock_path = b2.join("evil.sock");
    let _listener = UnixListener::bind(&sock_path).expect("bind unix socket");
    let diffs = mgr.diff_branch("notes", "ws-sock").expect("diff");
    assert!(diffs.iter().any(|d| d.path == "evil.sock"));
    let err = mgr
        .commit_branch("notes", "ws-sock")
        .expect_err("socket must fail");
    assert!(matches!(err, StateError::PolicyViolation(_)));
    mgr.discard_branch("ws-sock").expect("discard");

    // 3. Hostile setuid file (when host/sandbox allows setting suid bit; also tested live in KVM).
    let b3 = mgr
        .branch_rw("notes", "notes-s0", "ws-suid")
        .expect("branch");
    let suid_path = b3.join("suid-bin");
    fs::write(&suid_path, b"evil").expect("write");
    if fs::set_permissions(&suid_path, fs::Permissions::from_mode(0o4755)).is_ok() {
        let err = mgr
            .commit_branch("notes", "ws-suid")
            .expect_err("setuid must fail");
        assert!(matches!(err, StateError::PolicyViolation(_)));
    }
    mgr.discard_branch("ws-suid").expect("discard");
}

#[test]
fn rejects_absolute_and_root_escaping_symlinks_but_allows_intra_branch_symlinks() {
    let tmp = TempRoot::new("symlink-policy");
    let mut mgr = StateManager::open(tmp.path(), DirCopyDriver).expect("open");
    mgr.init_volume("notes", VolumeMode::Branchable)
        .expect("init");

    // 1. Absolute symlink (/etc/shadow) rejected by find_hostile_entries and commit_branch.
    let b_abs = mgr
        .branch_rw("notes", "notes-s0", "ws-abs")
        .expect("branch abs");
    symlink("/etc/shadow", b_abs.join("shadow")).expect("symlink abs");
    let hostile_abs = find_hostile_entries(&b_abs).expect("scan abs");
    assert!(
        hostile_abs
            .iter()
            .any(|e| e.contains("shadow") && e.contains("absolute symlink")),
        "expected absolute symlink in hostile entries: {hostile_abs:?}"
    );
    assert!(matches!(
        mgr.commit_branch("notes", "ws-abs"),
        Err(StateError::PolicyViolation(_))
    ));
    mgr.discard_branch("ws-abs").expect("discard abs");

    // 2. Root-escaping relative symlinks rejected at root and nested subdirs (including mid-path escape).
    let b_esc = mgr
        .branch_rw("notes", "notes-s0", "ws-esc")
        .expect("branch esc");
    fs::create_dir_all(b_esc.join("sub")).expect("mkdir sub");
    symlink("sub/../../etc/passwd", b_esc.join("root-esc")).expect("symlink root esc");
    symlink("../../etc/passwd", b_esc.join("sub/deep-esc")).expect("symlink deep esc");
    symlink("../../sub/ok.txt", b_esc.join("sub/bounce-esc")).expect("symlink bounce esc");
    let hostile_esc = find_hostile_entries(&b_esc).expect("scan esc");
    assert_eq!(
        hostile_esc.len(),
        3,
        "all 3 escaping symlinks must be rejected: {hostile_esc:?}"
    );
    assert!(
        hostile_esc
            .iter()
            .all(|e| e.contains("root-escaping symlink")),
        "unexpected hostile reasons: {hostile_esc:?}"
    );
    assert!(matches!(
        mgr.commit_branch("notes", "ws-esc"),
        Err(StateError::PolicyViolation(_))
    ));
    mgr.discard_branch("ws-esc").expect("discard esc");

    // 3. Safe intra-branch relative symlinks accepted by find_hostile_entries and commit_branch.
    let b_ok = mgr
        .branch_rw("notes", "notes-s0", "ws-ok")
        .expect("branch ok");
    fs::create_dir_all(b_ok.join("sub")).expect("mkdir sub");
    fs::write(b_ok.join("ok.txt"), b"safe content").expect("write ok");
    symlink("ok.txt", b_ok.join("latest")).expect("symlink latest");
    symlink("../ok.txt", b_ok.join("sub/link")).expect("symlink sub/link");
    symlink("./../ok.txt", b_ok.join("sub/cur-link")).expect("symlink sub/cur-link");
    assert!(
        find_hostile_entries(&b_ok).expect("scan ok").is_empty(),
        "benign intra-branch relative symlinks must be allowed"
    );
    let snap = mgr.commit_branch("notes", "ws-ok").expect("commit ok");
    assert_eq!(mgr.status().expect("status").volumes[0].head, snap);
}

#[test]
fn read_snapshot_file_reads_regular_files_and_rejects_symlinks_and_traversal() {
    let tmp = TempRoot::new("read-snap-nofollow");
    let mut mgr = StateManager::open(tmp.path(), DirCopyDriver).expect("open");
    mgr.init_volume("docs", VolumeMode::Branchable)
        .expect("init");

    let b = mgr.branch_rw("docs", "docs-s0", "ws-1").expect("branch");
    fs::create_dir_all(b.join("sub")).expect("mkdir sub");
    fs::write(b.join("ok.txt"), b"top-level").expect("write ok");
    fs::write(b.join("sub/nested.txt"), b"nested-data").expect("write nested");
    symlink("ok.txt", b.join("link.txt")).expect("symlink file");
    symlink("sub", b.join("dir_link")).expect("symlink dir");
    let snap = mgr.commit_branch("docs", "ws-1").expect("commit");

    // Regular files (top-level and nested) read cleanly.
    assert_eq!(
        mgr.read_snapshot_file(&snap, Path::new("ok.txt"))
            .expect("read ok.txt"),
        b"top-level"
    );
    assert_eq!(
        mgr.read_snapshot_file(&snap, Path::new("sub/nested.txt"))
            .expect("read nested"),
        b"nested-data"
    );

    // Direct symlink and intermediate directory symlink are rejected (even intra-branch ones).
    assert!(
        mgr.read_snapshot_file(&snap, Path::new("link.txt"))
            .is_err(),
        "direct symlink must be rejected"
    );
    assert!(
        mgr.read_snapshot_file(&snap, Path::new("dir_link/nested.txt"))
            .is_err(),
        "intermediate symlink directory must be rejected"
    );

    // Traversal, absolute, empty, and directory targets are rejected.
    for bad in [
        "",
        ".",
        "/etc/passwd",
        "../state.json",
        "sub/../../state.json",
        "sub",
    ] {
        assert!(
            mgr.read_snapshot_file(&snap, Path::new(bad)).is_err(),
            "read_snapshot_file must reject {bad:?}"
        );
        assert!(
            read_file_no_follow(&mgr.snapshot_path(&snap), Path::new(bad)).is_err(),
            "read_file_no_follow must reject {bad:?}"
        );
    }

    // Unknown snapshot ID returns NotFound.
    assert!(matches!(
        mgr.read_snapshot_file("missing-snap", Path::new("ok.txt")),
        Err(StateError::NotFound(_))
    ));
}

#[test]
fn live_vm_branch_attachment_blocks_commit_seal_and_discard_until_detached() {
    let tmp = TempRoot::new("branch-attach");
    let mut mgr = StateManager::open(tmp.path(), DirCopyDriver).expect("open");
    mgr.init_volume("repo", VolumeMode::Branchable)
        .expect("init");

    let b = mgr.branch_rw("repo", "repo-s0", "ws-vm").expect("branch");
    fs::write(b.join("work.txt"), b"vm-output").expect("write");

    // Initially unattached: attached_pid is None and omitted from state.json.
    let catalog_before = fs::read_to_string(tmp.path().join("state.json")).expect("read catalog");
    assert!(
        !catalog_before.contains("attached_pid"),
        "attached_pid must be omitted when None: {catalog_before}"
    );

    // Attach a live PID and verify another StateManager instance observes it atomically.
    let live_pid = std::process::id();
    mgr.attach_branch("ws-vm", live_pid).expect("attach");
    let mut peer = StateManager::open(tmp.path(), DirCopyDriver).expect("open peer");
    let status = peer.status().expect("peer status");
    assert_eq!(status.branches[0].attached_pid, Some(live_pid));

    // Double-attach must fail closed with BranchInUse.
    assert!(matches!(
        peer.attach_branch("ws-vm", 9999),
        Err(StateError::BranchInUse {
            ref branch_id,
            pid,
        }) if branch_id == "ws-vm" && pid == live_pid
    ));

    // commit_branch, seal_ro, and discard_branch must all fail closed with BranchInUse.
    let commit_err = peer
        .commit_branch("repo", "ws-vm")
        .expect_err("commit must fail while attached");
    assert_eq!(
        commit_err.to_string(),
        format!("branch 'ws-vm' is currently mounted by live VM/process pid {live_pid}")
    );
    assert!(matches!(
        commit_err,
        StateError::BranchInUse {
            ref branch_id,
            pid,
        } if branch_id == "ws-vm" && pid == live_pid
    ));

    assert!(matches!(
        peer.seal_ro("ws-vm", "repo-s1"),
        Err(StateError::BranchInUse {
            ref branch_id,
            pid,
        }) if branch_id == "ws-vm" && pid == live_pid
    ));
    assert!(matches!(
        peer.discard_branch("ws-vm"),
        Err(StateError::BranchInUse {
            ref branch_id,
            pid,
        }) if branch_id == "ws-vm" && pid == live_pid
    ));
    assert!(b.exists(), "attached branch directory must remain intact");

    // After detach, attached_pid is omitted again and commit succeeds cleanly.
    mgr.detach_branch("ws-vm").expect("detach");
    let catalog_after = fs::read_to_string(tmp.path().join("state.json")).expect("read catalog");
    assert!(
        !catalog_after.contains("attached_pid"),
        "attached_pid must be omitted after detach: {catalog_after}"
    );

    let snap = peer
        .commit_branch("repo", "ws-vm")
        .expect("commit after detach");
    assert_eq!(
        peer.read_snapshot_file(&snap, Path::new("work.txt"))
            .expect("read committed"),
        b"vm-output"
    );

    // Boot-time crash recovery (cleanup_uncommitted) still cleans up branches left attached by a dead VM.
    let _crashed = mgr
        .branch_rw("repo", &snap, "ws-crashed")
        .expect("branch crashed");
    mgr.attach_branch("ws-crashed", 7777)
        .expect("attach crashed");
    let report = mgr.cleanup_uncommitted().expect("cleanup");
    assert_eq!(report.dropped_branches, vec!["ws-crashed"]);
}

#[test]
fn set_branch_tainted_persists_and_omits_false_in_catalog_json() {
    let tmp = TempRoot::new("branch-tainted");
    let mut mgr = StateManager::open(tmp.path(), DirCopyDriver).expect("open");
    mgr.init_volume("notes", VolumeMode::Branchable)
        .expect("init");
    let _b = mgr
        .branch_rw("notes", "notes-s0", "b-taint")
        .expect("branch");

    // Default tainted == false must be omitted in state.json for Lean parity.
    let raw_before = fs::read_to_string(tmp.path().join("state.json")).expect("read catalog");
    assert!(
        !raw_before.contains("tainted"),
        "tainted=false must be omitted from state.json: {raw_before}"
    );

    mgr.set_branch_tainted("b-taint", true)
        .expect("mark tainted");
    let raw_tainted = fs::read_to_string(tmp.path().join("state.json")).expect("read catalog");
    assert!(raw_tainted.contains("\"tainted\": true"));

    // Separate handle observes persisted taint.
    let mut peer = StateManager::open(tmp.path(), DirCopyDriver).expect("open peer");
    let status = peer.status().expect("status");
    let branch = status
        .branches
        .iter()
        .find(|b| b.id == "b-taint")
        .expect("branch exists");
    assert!(branch.tainted);

    // Clearing taint omits field again.
    peer.set_branch_tainted("b-taint", false)
        .expect("clear taint");
    let raw_cleared = fs::read_to_string(tmp.path().join("state.json")).expect("read catalog");
    assert!(!raw_cleared.contains("tainted"));

    // Unknown branch fails NotFound.
    assert!(matches!(
        peer.set_branch_tainted("no-such-branch", true),
        Err(StateError::NotFound(_))
    ));
}

#[test]
fn rewind_volume_updates_head_and_rejects_wrong_volume_leases_and_unknown_snapshots() {
    let tmp = TempRoot::new("rewind");
    let mut mgr = StateManager::open(tmp.path(), DirCopyDriver).expect("open");
    mgr.init_volume("notes", VolumeMode::Branchable)
        .expect("init notes");
    mgr.init_volume("other", VolumeMode::Branchable)
        .expect("init other");
    mgr.init_volume("db", VolumeMode::Exclusive)
        .expect("init db");

    // Create two commits on `notes`: notes-s0 -> snap1 -> snap2.
    let b1 = mgr.branch_rw("notes", "notes-s0", "b1").expect("branch b1");
    fs::write(b1.join("doc.txt"), b"v1").expect("write v1");
    let snap1 = mgr.commit_branch("notes", "b1").expect("commit b1");

    let b2 = mgr.branch_rw("notes", &snap1, "b2").expect("branch b2");
    fs::write(b2.join("doc.txt"), b"v2").expect("write v2");
    let snap2 = mgr.commit_branch("notes", "b2").expect("commit b2");
    assert_eq!(
        mgr.read_snapshot_file(&snap2, Path::new("doc.txt"))
            .unwrap(),
        b"v2"
    );

    // 1. Rewind `notes` back to `snap1` succeeds and persists across handles.
    let rewound = mgr.rewind_volume("notes", &snap1).expect("rewind to snap1");
    assert_eq!(rewound.head, snap1);
    let mut peer = StateManager::open(tmp.path(), DirCopyDriver).expect("open peer");
    let st = peer.status().expect("status");
    let notes_vol = st.volumes.iter().find(|v| v.name == "notes").unwrap();
    assert_eq!(notes_vol.head, snap1);
    assert_eq!(
        peer.read_snapshot_file(&notes_vol.head, Path::new("doc.txt"))
            .unwrap(),
        b"v1"
    );

    // 2. Wrong-volume snapshot rejected with PolicyViolation.
    assert!(matches!(
        mgr.rewind_volume("notes", "other-s0"),
        Err(StateError::PolicyViolation(_))
    ));

    // 3. Unknown snapshot rejected with NotFound.
    assert!(matches!(
        mgr.rewind_volume("notes", "notes-nonexistent"),
        Err(StateError::NotFound(_))
    ));

    // 4. Unknown volume rejected with NotFound.
    assert!(matches!(
        mgr.rewind_volume("missing", &snap1),
        Err(StateError::NotFound(_))
    ));

    // 5. Active Lease::Permanent rejected with LeaseConflict.
    mgr.acquire_permanent_lease("db", "pg-svc")
        .expect("acquire permanent lease");
    assert!(matches!(
        mgr.rewind_volume("db", "db-s0"),
        Err(StateError::LeaseConflict { ref volume, active: Lease::Permanent(ref h) })
            if volume == "db" && h == "pg-svc"
    ));
    mgr.release_permanent_lease("db", "pg-svc")
        .expect("release permanent lease");

    // 6. Active Lease::Maint rejected with LeaseConflict.
    let _mb = mgr
        .branch_rw_with_intent("db", "db-s0", "maint-1", BranchIntent::Maint)
        .expect("maint branch");
    assert!(matches!(
        mgr.rewind_volume("db", "db-s0"),
        Err(StateError::LeaseConflict { ref volume, active: Lease::Maint(ref b) })
            if volume == "db" && b == "maint-1"
    ));
    mgr.discard_branch("maint-1").expect("discard maint");

    // Once lease is released, rewinding `db` to `db-s0` succeeds.
    let db_rewound = mgr.rewind_volume("db", "db-s0").expect("rewind db");
    assert_eq!(db_rewound.head, "db-s0");
}

#[test]
fn delete_unreferenced_snapshot_enforces_pinning() {
    let dir = TempRoot::new("del-snap");
    let mut mgr = StateManager::open(dir.path(), DirCopyDriver).unwrap();
    mgr.init_volume("cache", VolumeMode::Branchable).unwrap();

    // Volume HEAD cannot be deleted.
    assert!(matches!(
        mgr.delete_unreferenced_snapshot("cache-s0"),
        Err(StateError::PolicyViolation(_))
    ));
    // Non-existent snapshot returns Ok(false).
    assert_eq!(mgr.delete_unreferenced_snapshot("missing-snap").unwrap(), false);

    // Build retained parent -> child snapshot chain.
    let b0 = mgr.branch_rw("cache", "cache-s0", "b0").unwrap();
    fs::write(b0.join("l0"), b"layer0").unwrap();
    mgr.seal_branch_retained("b0", "oci-l0").unwrap();

    let b1 = mgr.branch_rw("cache", "oci-l0", "b1").unwrap();
    fs::write(b1.join("l1"), b"layer1").unwrap();
    mgr.seal_branch_retained("b1", "oci-l1").unwrap();

    // Parent snapshot cannot be deleted while child exists.
    assert!(matches!(
        mgr.delete_unreferenced_snapshot("oci-l0"),
        Err(StateError::PolicyViolation(_))
    ));

    // Snapshot pinned as active branch base cannot be deleted.
    let _b2 = mgr.branch_rw("cache", "oci-l1", "b2").unwrap();
    assert!(matches!(
        mgr.delete_unreferenced_snapshot("oci-l1"),
        Err(StateError::PolicyViolation(_))
    ));
    mgr.discard_branch("b2").unwrap();

    // Leaf-first deletion succeeds cleanly.
    assert!(mgr.delete_unreferenced_snapshot("oci-l1").unwrap());
    assert!(mgr.delete_unreferenced_snapshot("oci-l0").unwrap());
    assert_eq!(mgr.delete_unreferenced_snapshot("oci-l0").unwrap(), false);
}
