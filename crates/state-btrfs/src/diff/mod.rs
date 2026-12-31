//! Host-side tree diffing, hostile entry scanning, and safe import/export streaming.

mod hostile;
mod patch;
mod transfer;

pub const MAX_DIFF_DEPTH: usize = crate::driver::MAX_TREE_DEPTH;
pub const MAX_DIFF_ENTRIES: usize = 100_000;
pub const MAX_IMPORT_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_IMPORT_ENTRIES: usize = MAX_DIFF_ENTRIES;
pub const STREAM_CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_PATCH_FILE_BYTES: u64 = 256 * 1024;
pub const MAX_PATCH_TOTAL_BYTES: usize = 512 * 1024;

pub use hostile::{classify_hostile_symlink, find_hostile_entries};
pub use patch::{
    BranchPatch, DiffEntry, DiffKind, diff_trees, diff_trees_patch, open_regular_nofollow,
    read_file_no_follow, read_file_no_follow_bounded,
};
pub use transfer::{
    ExportEvent, ImportStagingWriter, TransferLimits, copy_tree_safe, validate_rel_path_strict,
    walk_export_tree,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "alembic-diff-test-{label}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for TestDir {
        type Target = Path;
        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl AsRef<Path> for TestDir {
        fn as_ref(&self) -> &Path {
            &self.0
        }
    }

    fn temp_dir(label: &str) -> TestDir {
        TestDir::new(label)
    }

    #[test]
    fn find_hostile_entries_rejects_chained_relative_symlink_escape_and_loops() {
        let root = temp_dir("symlink-chain");
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::create_dir_all(root.join("x")).unwrap();
        symlink("../..", root.join("a/b/l1")).unwrap();
        symlink("../a/b/l1", root.join("x/ok")).unwrap();
        assert!(
            find_hostile_entries(&root).unwrap().is_empty(),
            "in-tree chained symlink must be allowed"
        );

        symlink("../a/b/l1/../../..", root.join("x/l2")).unwrap();
        let bad = find_hostile_entries(&root).unwrap();
        assert!(
            bad.iter()
                .any(|e| e.contains("x/l2") && e.contains("root-escaping")),
            "expected chained escape on x/l2, got {bad:?}"
        );

        fs::remove_file(root.join("x/l2")).unwrap();
        symlink("loop_b", root.join("loop_a")).unwrap();
        symlink("loop_a", root.join("loop_b")).unwrap();
        let loop_bad = find_hostile_entries(&root).unwrap();
        assert!(
            loop_bad.iter().any(|e| e.contains("loop")),
            "expected symlink loop detection, got {loop_bad:?}"
        );
    }

    #[test]
    fn copy_tree_safe_imports_clean_tree_and_rejects_hostile_inputs() {
        let src = temp_dir("import-src");
        let dst = temp_dir("import-dst");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("sub/hello.txt"), b"hello\n").unwrap();
        symlink("hello.txt", src.join("sub/link.txt")).unwrap();

        let copied = copy_tree_safe(&src, &dst).unwrap();
        assert_eq!(copied, 6);
        assert_eq!(
            fs::read_to_string(dst.join("sub/hello.txt")).unwrap(),
            "hello\n"
        );
        assert_eq!(
            fs::read_link(dst.join("sub/link.txt")).unwrap(),
            PathBuf::from("hello.txt")
        );

        assert!(copy_tree_safe(Path::new("relative/dir"), &dst).is_err());

        let link_parent = temp_dir("import-root-parent");
        let link_root = link_parent.join("sym");
        symlink(&src, &link_root).unwrap();
        let dst2 = temp_dir("import-dst2");
        assert!(copy_tree_safe(&link_root, &dst2).is_err());

        let bad_src = temp_dir("import-bad");
        symlink("../../etc/passwd", bad_src.join("escape")).unwrap();
        assert!(copy_tree_safe(&bad_src, &dst2).is_err());

        let chain_src = temp_dir("import-chain");
        fs::create_dir_all(chain_src.join("a/b")).unwrap();
        fs::create_dir_all(chain_src.join("x")).unwrap();
        symlink("../..", chain_src.join("a/b/l1")).unwrap();
        symlink("../a/b/l1/../../..", chain_src.join("x/l2")).unwrap();
        assert!(copy_tree_safe(&chain_src, &dst2).is_err());
    }

    #[test]
    fn diff_trees_patch_handles_text_binary_oversized_and_truncation() {
        let base = temp_dir("patch-base");
        let target = temp_dir("patch-target");
        fs::write(base.join("app.txt"), "l1\nl2\nl3\n").unwrap();
        fs::write(base.join("del.txt"), "gone\n").unwrap();
        fs::write(target.join("app.txt"), "l1\nL2\nl3\n").unwrap();
        fs::write(target.join("add.txt"), "new line\n").unwrap();
        fs::write(target.join("bin.dat"), [0u8, 1, 2, 3]).unwrap();

        let (entries, patch, truncated) = diff_trees_patch(&base, &target).unwrap();
        assert_eq!(entries.len(), 4);
        assert!(!truncated);
        assert!(patch.contains("--- a/app.txt"));
        assert!(patch.contains("+++ b/app.txt"));
        assert!(patch.contains("-l2"));
        assert!(patch.contains("+L2"));
        assert!(patch.contains("+++ b/add.txt"));
        assert!(patch.contains("--- a/del.txt"));
        assert!(patch.contains("Binary files a/bin.dat and b/bin.dat differ"));

        let big = vec![b'a'; (MAX_PATCH_FILE_BYTES + 10) as usize];
        fs::write(target.join("big.txt"), &big).unwrap();
        let (_, patch2, _) = diff_trees_patch(&base, &target).unwrap();
        assert!(patch2.contains("Oversized file big.txt"));

        for i in 0..8 {
            let content: String = (0..1800)
                .map(|j| format!("line-{i}-{j:04}-abcdefghijklmnopqrstuvwxyz0123456789\n"))
                .collect();
            fs::write(target.join(format!("many-{i}.txt")), content).unwrap();
        }
        let (_, patch3, trunc3) = diff_trees_patch(&base, &target).unwrap();
        assert!(trunc3);
        assert!(patch3.len() <= MAX_PATCH_TOTAL_BYTES);
    }

    #[test]
    fn validate_rel_path_strict_and_staging_writer_enforce_invariants() {
        assert_eq!(
            validate_rel_path_strict("src/main.rs").unwrap(),
            vec!["src", "main.rs"]
        );
        for bad in [
            "", "/abs", "a/../b", "../esc", "./dot", "a/./b", "a//b", "a\\b", "a\0b",
        ] {
            assert!(
                validate_rel_path_strict(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        let staging = temp_dir("staging-ok");
        let mut w = ImportStagingWriter::new(
            staging.to_path_buf(),
            TransferLimits {
                max_bytes: 16,
                max_entries: 4,
            },
        )
        .unwrap();
        w.add_dir("sub", 0o555).unwrap();
        w.begin_file("sub/a.txt", 0o644, 5).unwrap();
        w.write_file_chunk(b"he").unwrap();
        w.write_file_chunk(b"llo").unwrap();
        w.end_file().unwrap();
        w.add_symlink("sub/link", "a.txt").unwrap();
        let (entries, bytes) = w.finish().unwrap();
        assert_eq!((entries, bytes), (3, 5));
        assert_eq!(fs::read(staging.join("sub/a.txt")).unwrap(), b"hello");

        let bad = temp_dir("staging-bad");
        let mut bw = ImportStagingWriter::new(
            bad.to_path_buf(),
            TransferLimits {
                max_bytes: 8,
                max_entries: 2,
            },
        )
        .unwrap();
        assert!(bw.add_dir("../evil", 0o755).is_err());
        assert!(bw.add_dir("suid", 0o4755).is_err());
        assert!(bw.begin_file("s", 0o4644, 1).is_err());
        assert!(bw.add_symlink("esc", "../../etc/passwd").is_err());
        assert!(bw.add_symlink("abs", "/etc/passwd").is_err());
        assert!(bw.begin_file("big", 0o644, 9).is_err());
        bw.begin_file("f1", 0o644, 4).unwrap();
        assert!(bw.write_file_chunk(b"12345").is_err());
        assert!(bw.end_file().is_err());
        assert!(bw.begin_file("f1", 0o644, 4).is_err());
        let mut bw2 = ImportStagingWriter::new(
            bad.to_path_buf(),
            TransferLimits {
                max_bytes: 8,
                max_entries: 2,
            },
        )
        .unwrap();
        bw2.begin_file("f2", 0o644, 4).unwrap();
        bw2.write_file_chunk(b"1234").unwrap();
        bw2.end_file().unwrap();
        bw2.begin_file("f3", 0o644, 1).unwrap();
        bw2.write_file_chunk(b"x").unwrap();
        bw2.end_file().unwrap();
        assert!(bw2.begin_file("f4", 0o644, 1).is_err());
    }

    #[test]
    fn walk_export_tree_streams_and_rejects_symlinks_and_setuid() {
        let src = temp_dir("export-src");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("nested/data.txt"), b"abcdef").unwrap();

        let mut events = Vec::new();
        let (entries, bytes) =
            walk_export_tree(&src, TransferLimits::default(), |ev| -> io::Result<()> {
                events.push(ev);
                Ok(())
            })
            .unwrap();
        assert_eq!((entries, bytes), (2, 6));
        assert!(matches!(events[0], ExportEvent::Dir { ref path, .. } if path == "nested"));
        assert!(
            matches!(events[1], ExportEvent::FileBegin { ref path, size: 6, .. } if path == "nested/data.txt")
        );
        assert!(matches!(events[2], ExportEvent::FileChunk(ref b) if b == b"abcdef"));
        assert!(matches!(events[3], ExportEvent::FileEnd));

        assert!(
            walk_export_tree(
                &src,
                TransferLimits {
                    max_bytes: 5,
                    max_entries: 10,
                },
                |_| -> io::Result<()> { Ok(()) }
            )
            .is_err()
        );

        // Safe intra-volume relative symlink exports cleanly.
        symlink("data.txt", src.join("nested/sym")).unwrap();
        let mut sym_events = Vec::new();
        let (entries, bytes) =
            walk_export_tree(&src, TransferLimits::default(), |ev| -> io::Result<()> {
                sym_events.push(ev);
                Ok(())
            })
            .unwrap();
        assert_eq!((entries, bytes), (3, 6));
        assert!(sym_events.iter().any(|ev| matches!(
            ev,
            ExportEvent::Symlink { path, target }
                if path == "nested/sym" && target == "data.txt"
        )));

        // Direct escaping relative symlink is rejected before emitting any frames.
        symlink("../../etc/passwd", src.join("nested/esc")).unwrap();
        let mut emitted = 0usize;
        assert!(
            walk_export_tree(&src, TransferLimits::default(), |_| -> io::Result<()> {
                emitted += 1;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(emitted, 0);
        let _ = fs::remove_file(src.join("nested/esc"));

        // Chained relative symlink escape is rejected before emitting any frames.
        fs::create_dir_all(src.join("a/b")).unwrap();
        symlink("..", src.join("a/b/up")).unwrap();
        symlink("a/b/up/../../etc/passwd", src.join("chain-esc")).unwrap();
        assert!(
            walk_export_tree(&src, TransferLimits::default(), |_| -> io::Result<()> {
                emitted += 1;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(emitted, 0);
        let _ = fs::remove_file(src.join("chain-esc"));
        let _ = fs::remove_dir_all(src.join("a"));

        // Absolute symlink is rejected.
        symlink("/etc/passwd", src.join("abs-esc")).unwrap();
        assert!(
            walk_export_tree(&src, TransferLimits::default(), |_| -> io::Result<()> {
                emitted += 1;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(emitted, 0);
        let _ = fs::remove_file(src.join("abs-esc"));

        // Symlink loop is rejected.
        symlink("loop-b", src.join("loop-a")).unwrap();
        symlink("loop-a", src.join("loop-b")).unwrap();
        assert!(
            walk_export_tree(&src, TransferLimits::default(), |_| -> io::Result<()> {
                emitted += 1;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(emitted, 0);
    }
}
