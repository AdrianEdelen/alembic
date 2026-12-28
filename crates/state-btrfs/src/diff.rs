use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o400000;

use serde::{Deserialize, Serialize};

pub const MAX_DIFF_DEPTH: usize = 64;
pub const MAX_DIFF_ENTRIES: usize = 10_000;
const MAX_COMPARE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SYMLINK_HOPS: usize = 40;
const MAX_SYMLINK_PENDING_COMPONENTS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Added,
    Modified,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffEntry {
    pub kind: DiffKind,
    pub path: String,
    pub old_size: Option<u64>,
    pub new_size: Option<u64>,
}

impl fmt::Display for DiffEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.kind, self.old_size, self.new_size) {
            (DiffKind::Added, _, Some(n)) => write!(f, "+ {} ({} B)", self.path, n),
            (DiffKind::Deleted, Some(o), _) => write!(f, "- {} ({} B)", self.path, o),
            (DiffKind::Modified, Some(o), Some(n)) => {
                write!(f, "~ {} ({} B -> {} B)", self.path, o, n)
            }
            _ => write!(f, "{:?} {}", self.kind, self.path),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TreeEntry {
    File { size: u64, full_path: PathBuf },
    Symlink { target: PathBuf, size: u64 },
    Special { mode: u32 },
}

impl TreeEntry {
    fn size(&self) -> u64 {
        match self {
            TreeEntry::File { size, .. } | TreeEntry::Symlink { size, .. } => *size,
            TreeEntry::Special { .. } => 0,
        }
    }
}

/// Scans a guest-writable tree for hostile entries that must never be committed to host state:
/// special files (FIFOs, sockets, char/block devices), setuid/setgid bits, and absolute,
/// root-escaping (including chained relative), or looping symlinks.
pub fn find_hostile_entries(root: &Path) -> io::Result<Vec<String>> {
    let root_meta = fs::symlink_metadata(root)?;
    if !root_meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("scan root {} is not a directory", root.display()),
        ));
    }
    let mut bad = Vec::new();
    let mut symlinks = BTreeMap::new();
    let mut flagged_symlinks = BTreeSet::new();
    let mut count = 0usize;
    scan_hostile(
        root,
        "",
        0,
        &mut count,
        &mut symlinks,
        &mut flagged_symlinks,
        &mut bad,
    )?;

    for (rel, target) in &symlinks {
        if flagged_symlinks.contains(rel) {
            continue;
        }
        if let Some(reason) = resolve_symlink_chain(rel, target, &symlinks) {
            bad.push(format!("{rel} ({reason} -> {})", target.display()));
        }
    }
    Ok(bad)
}

fn resolve_symlink_chain(
    link_rel: &str,
    target: &Path,
    symlinks: &BTreeMap<String, PathBuf>,
) -> Option<&'static str> {
    let mut cur: Vec<String> = link_rel
        .rsplit_once('/')
        .map(|(parent, _)| parent.split('/').map(str::to_owned).collect())
        .unwrap_or_default();
    let mut pending: VecDeque<Component<'_>> = target.components().collect();
    let mut hops = 0usize;

    while let Some(comp) = pending.pop_front() {
        match comp {
            Component::RootDir | Component::Prefix(_) => return Some("absolute symlink"),
            Component::CurDir => {}
            Component::ParentDir => {
                if cur.pop().is_none() {
                    return Some("root-escaping symlink chain");
                }
            }
            Component::Normal(name) => {
                cur.push(name.to_string_lossy().into_owned());
                let cur_rel = cur.join("/");
                if let Some(next_target) = symlinks.get(&cur_rel) {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Some("symlink loop/hop limit exceeded");
                    }
                    cur.pop();
                    let next_comps: Vec<Component<'_>> = next_target.components().collect();
                    if pending.len() + next_comps.len() > MAX_SYMLINK_PENDING_COMPONENTS {
                        return Some("symlink expansion limit exceeded");
                    }
                    for c in next_comps.into_iter().rev() {
                        pending.push_front(c);
                    }
                }
            }
        }
    }
    None
}

fn classify_hostile_symlink(parent_depth: usize, target: &Path) -> Option<&'static str> {
    if target.is_absolute() {
        return Some("absolute symlink");
    }
    let mut depth = parent_depth as isize;
    for comp in target.components() {
        match comp {
            Component::RootDir | Component::Prefix(_) => return Some("absolute symlink"),
            Component::CurDir => {}
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Some("root-escaping symlink");
                }
            }
            Component::Normal(_) => {
                depth += 1;
            }
        }
    }
    None
}

fn scan_hostile(
    dir: &Path,
    prefix: &str,
    depth: usize,
    count: &mut usize,
    symlinks: &mut BTreeMap<String, PathBuf>,
    flagged_symlinks: &mut BTreeSet<String>,
    bad: &mut Vec<String>,
) -> io::Result<()> {
    if depth > MAX_DIFF_DEPTH {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("directory nesting exceeds limit ({MAX_DIFF_DEPTH})"),
        ));
    }
    let mut names: Vec<_> = fs::read_dir(dir)?
        .map(|e| Ok(e?.file_name()))
        .collect::<io::Result<_>>()?;
    names.sort();
    for name in names {
        *count += 1;
        if *count > MAX_DIFF_ENTRIES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("entry count exceeds limit ({MAX_DIFF_ENTRIES})"),
            ));
        }
        let name_str = name.to_string_lossy();
        let rel = if prefix.is_empty() {
            name_str.into_owned()
        } else {
            format!("{prefix}/{name_str}")
        };
        let full = dir.join(&name);
        let meta = fs::symlink_metadata(&full)?;
        let ft = meta.file_type();
        let mode = meta.mode();
        if ft.is_dir() {
            if mode & 0o6000 != 0 {
                bad.push(format!("{rel} (setuid/setgid dir)"));
            }
            scan_hostile(
                &full,
                &rel,
                depth + 1,
                count,
                symlinks,
                flagged_symlinks,
                bad,
            )?;
        } else if ft.is_file() {
            if mode & 0o6000 != 0 {
                bad.push(format!("{rel} (setuid/setgid file)"));
            }
        } else if ft.is_symlink() {
            let target = fs::read_link(&full)?;
            if let Some(reason) = classify_hostile_symlink(depth, &target) {
                bad.push(format!("{rel} ({reason} -> {})", target.display()));
                flagged_symlinks.insert(rel.clone());
            }
            symlinks.insert(rel, target);
        } else {
            bad.push(format!("{rel} (special file mode=0o{mode:o})"));
        }
    }
    Ok(())
}

/// Pure host-side recursive diff between two trees.
/// Never follows symlinks, so guest symlinks cannot escape either root.
pub fn diff_trees(base_root: &Path, target_root: &Path) -> io::Result<Vec<DiffEntry>> {
    let mut base_entries = BTreeMap::new();
    let mut target_entries = BTreeMap::new();
    collect_tree(base_root, "", 0, &mut base_entries)?;
    collect_tree(target_root, "", 0, &mut target_entries)?;

    let all_paths: BTreeSet<&String> = base_entries.keys().chain(target_entries.keys()).collect();

    let mut diffs = Vec::new();
    for rel in all_paths {
        match (base_entries.get(rel), target_entries.get(rel)) {
            (None, Some(new_e)) => diffs.push(DiffEntry {
                kind: DiffKind::Added,
                path: rel.clone(),
                old_size: None,
                new_size: Some(new_e.size()),
            }),
            (Some(old_e), None) => diffs.push(DiffEntry {
                kind: DiffKind::Deleted,
                path: rel.clone(),
                old_size: Some(old_e.size()),
                new_size: None,
            }),
            (Some(old_e), Some(new_e)) => {
                if entries_differ(old_e, new_e)? {
                    diffs.push(DiffEntry {
                        kind: DiffKind::Modified,
                        path: rel.clone(),
                        old_size: Some(old_e.size()),
                        new_size: Some(new_e.size()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    Ok(diffs)
}

fn collect_tree(
    dir: &Path,
    prefix: &str,
    depth: usize,
    out: &mut BTreeMap<String, TreeEntry>,
) -> io::Result<()> {
    if depth > MAX_DIFF_DEPTH {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("directory nesting exceeds limit ({MAX_DIFF_DEPTH})"),
        ));
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        names.push(entry.file_name());
    }
    names.sort();

    for name in names {
        if out.len() >= MAX_DIFF_ENTRIES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("entry count exceeds limit ({MAX_DIFF_ENTRIES})"),
            ));
        }
        let name_str = name.to_string_lossy();
        let rel = if prefix.is_empty() {
            name_str.into_owned()
        } else {
            format!("{prefix}/{name_str}")
        };
        let full = dir.join(&name);
        let meta = fs::symlink_metadata(&full)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            collect_tree(&full, &rel, depth + 1, out)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&full)?;
            let size = target.as_os_str().len() as u64;
            out.insert(rel, TreeEntry::Symlink { target, size });
        } else if ft.is_file() {
            out.insert(
                rel,
                TreeEntry::File {
                    size: meta.len(),
                    full_path: full,
                },
            );
        } else {
            // Never silently hide FIFOs, sockets, or device nodes from host outside-in diffs.
            out.insert(rel, TreeEntry::Special { mode: meta.mode() });
        }
    }
    Ok(())
}

fn entries_differ(a: &TreeEntry, b: &TreeEntry) -> io::Result<bool> {
    match (a, b) {
        (
            TreeEntry::File {
                size: s1,
                full_path: p1,
            },
            TreeEntry::File {
                size: s2,
                full_path: p2,
            },
        ) => {
            if s1 != s2 {
                return Ok(true);
            }
            if *s1 > MAX_COMPARE_BYTES {
                // Fail conservatively on huge/sparse files rather than letting a guest DoS host diff.
                return Ok(true);
            }
            files_differ(p1, p2)
        }
        (TreeEntry::Symlink { target: t1, .. }, TreeEntry::Symlink { target: t2, .. }) => {
            Ok(t1 != t2)
        }
        (TreeEntry::Special { mode: m1 }, TreeEntry::Special { mode: m2 }) => Ok(m1 != m2),
        _ => Ok(true),
    }
}

/// Safely reads a regular file at `rel_path` beneath `root` without ever following symlinks.
/// Rejects empty, absolute, root, or `..` path components, verifies every intermediate directory
/// and the final path via `symlink_metadata`, and opens the file with `O_NOFOLLOW`.
pub fn read_file_no_follow(root: &Path, rel_path: &Path) -> io::Result<Vec<u8>> {
    if rel_path.as_os_str().is_empty() || rel_path.is_absolute() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid relative path {}", rel_path.display()),
        ));
    }

    let mut components = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(c) => components.push(c),
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) | Component::ParentDir => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("disallowed path component in {}", rel_path.display()),
                ));
            }
        }
    }
    if components.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("empty relative path {}", rel_path.display()),
        ));
    }
    if components.len() > MAX_DIFF_DEPTH {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("path nesting exceeds limit ({MAX_DIFF_DEPTH})"),
        ));
    }

    let root_meta = fs::symlink_metadata(root)?;
    if !root_meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("snapshot root {} is not a directory", root.display()),
        ));
    }

    let mut cur = root.to_path_buf();
    for comp in &components[..components.len() - 1] {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("refusing to traverse symlink {}", cur.display()),
            ));
        }
        if !ft.is_dir() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("path component {} is not a directory", cur.display()),
            ));
        }
    }

    cur.push(components[components.len() - 1]);
    let meta = fs::symlink_metadata(&cur)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing to follow symlink {}", cur.display()),
        ));
    }
    if !ft.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("refusing to read non-regular file {}", cur.display()),
        ));
    }

    let mut f = open_regular_nofollow(&cur)?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    Ok(data)
}

fn open_regular_nofollow(p: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(p)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("refusing to read non-regular file {}", p.display()),
        ));
    }
    Ok(f)
}

fn files_differ(p1: &Path, p2: &Path) -> io::Result<bool> {
    let mut f1 = open_regular_nofollow(p1)?;
    let mut f2 = open_regular_nofollow(p2)?;
    let mut buf1 = [0u8; 8192];
    let mut buf2 = [0u8; 8192];
    loop {
        let n1 = read_chunk(&mut f1, &mut buf1)?;
        let n2 = read_chunk(&mut f2, &mut buf2)?;
        if n1 != n2 || buf1[..n1] != buf2[..n2] {
            return Ok(true);
        }
        if n1 == 0 {
            return Ok(false);
        }
    }
}

fn read_chunk(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..])? {
            0 => break,
            n => total += n,
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "alembic-diff-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn find_hostile_entries_rejects_chained_relative_symlink_escape_and_loops() {
        let root = temp_dir("symlink-chain");
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::create_dir_all(root.join("x")).unwrap();
        // Benign single hop to root: `a/b/l1 -> ../..`
        symlink("../..", root.join("a/b/l1")).unwrap();
        // Benign chained symlink staying inside root: `x/ok -> ../a/b/l1`
        symlink("../a/b/l1", root.join("x/ok")).unwrap();
        assert!(
            find_hostile_entries(&root).unwrap().is_empty(),
            "in-tree chained symlink must be allowed"
        );

        // Chained escape: `x/l2 -> ../a/b/l1/../../..` escapes root after resolving `l1`!
        symlink("../a/b/l1/../../..", root.join("x/l2")).unwrap();
        let bad = find_hostile_entries(&root).unwrap();
        assert!(
            bad.iter()
                .any(|e| e.contains("x/l2") && e.contains("root-escaping")),
            "expected chained escape on x/l2, got {bad:?}"
        );

        // Clean up x/l2, test mutual symlink loop.
        fs::remove_file(root.join("x/l2")).unwrap();
        symlink("loop_b", root.join("loop_a")).unwrap();
        symlink("loop_a", root.join("loop_b")).unwrap();
        let loop_bad = find_hostile_entries(&root).unwrap();
        assert!(
            loop_bad.iter().any(|e| e.contains("loop")),
            "expected symlink loop detection, got {loop_bad:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
