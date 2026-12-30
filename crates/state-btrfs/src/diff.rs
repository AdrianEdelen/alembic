use alembic_gatekeeper::persist::{O_NOFOLLOW, O_NONBLOCK};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const MAX_DIFF_DEPTH: usize = crate::driver::MAX_TREE_DEPTH;
pub const MAX_DIFF_ENTRIES: usize = 10_000;
pub const MAX_IMPORT_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_PATCH_FILE_BYTES: u64 = 256 * 1024;
pub const MAX_PATCH_TOTAL_BYTES: usize = 512 * 1024;
const MAX_COMPARE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PATCH_LCS_CELLS: usize = 2_000_000;
const UNIFIED_CONTEXT_LINES: usize = 3;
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

/// Structured diff summary plus bounded unified text patch for a branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BranchPatch {
    pub volume: String,
    pub branch_id: String,
    pub entries: Vec<DiffEntry>,
    pub patch: String,
    pub truncated: bool,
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

/// Safely copies a host directory tree into an existing destination directory (`dst`) without
/// following symlinks, enforcing depth/entry/byte caps and rejecting hostile entries before
/// and after copying (defense-in-depth against TOCTOU races).
pub fn copy_tree_safe(src: &Path, dst: &Path) -> io::Result<u64> {
    if !src.is_absolute() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("import source path must be absolute: {}", src.display()),
        ));
    }
    let src_meta = fs::symlink_metadata(src)?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "import source must be a real directory (symlinks rejected): {}",
                src.display()
            ),
        ));
    }
    let dst_meta = fs::symlink_metadata(dst)?;
    if !dst_meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("import destination is not a directory: {}", dst.display()),
        ));
    }

    let hostile = find_hostile_entries(src)?;
    if !hostile.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "refusing to import directory with hostile entries: {}",
                hostile.join(", ")
            ),
        ));
    }

    let mut count = 0usize;
    let mut total_bytes = 0u64;
    copy_dir_safe_inner(src, dst, 0, &mut count, &mut total_bytes)?;

    let post_hostile = find_hostile_entries(dst)?;
    if !post_hostile.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "imported tree contains hostile entries after copy: {}",
                post_hostile.join(", ")
            ),
        ));
    }
    Ok(total_bytes)
}

fn copy_dir_safe_inner(
    src: &Path,
    dst: &Path,
    depth: usize,
    count: &mut usize,
    total_bytes: &mut u64,
) -> io::Result<()> {
    if depth > MAX_DIFF_DEPTH {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("directory nesting exceeds limit ({MAX_DIFF_DEPTH})"),
        ));
    }
    let mut names: Vec<_> = fs::read_dir(src)?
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
        let src_path = src.join(&name);
        let dst_path = dst.join(&name);
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();
        let mode = meta.mode();
        if ft.is_dir() {
            if mode & 0o6000 != 0 {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!(
                        "refusing to import setuid/setgid dir {}",
                        src_path.display()
                    ),
                ));
            }
            fs::create_dir(&dst_path)?;
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o755))?;
            copy_dir_safe_inner(&src_path, &dst_path, depth + 1, count, total_bytes)?;
        } else if ft.is_file() {
            if mode & 0o6000 != 0 {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!(
                        "refusing to import setuid/setgid file {}",
                        src_path.display()
                    ),
                ));
            }
            let mut in_file = open_regular_nofollow(&src_path)?;
            let remaining = MAX_IMPORT_BYTES.saturating_sub(*total_bytes);
            let mut out_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(O_NOFOLLOW)
                .mode((mode & 0o777) | 0o200)
                .open(&dst_path)?;
            let mut buf = [0u8; 8192];
            let mut copied = 0u64;
            loop {
                let n = in_file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                copied = copied.saturating_add(n as u64);
                if copied > remaining {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        format!("import exceeds {MAX_IMPORT_BYTES} byte limit"),
                    ));
                }
                out_file.write_all(&buf[..n])?;
            }
            *total_bytes = total_bytes.saturating_add(copied);
        } else if ft.is_symlink() {
            let target = fs::read_link(&src_path)?;
            if target.is_absolute() {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("refusing to import absolute symlink {}", src_path.display()),
                ));
            }
            symlink(target, &dst_path)?;
        } else {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "refusing to import special file {} (mode=0o{mode:o})",
                    src_path.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Safely reads a regular file at `rel_path` beneath `root` without ever following symlinks.
/// Rejects empty, absolute, root, or `..` path components, verifies every intermediate directory
/// and the final path via `symlink_metadata`, and opens the file with `O_NOFOLLOW`.
pub fn read_file_no_follow(root: &Path, rel_path: &Path) -> io::Result<Vec<u8>> {
    read_file_no_follow_inner(root, rel_path, None)
}

/// Same as [`read_file_no_follow`], reading at most `max_bytes`.
pub fn read_file_no_follow_bounded(
    root: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> io::Result<Vec<u8>> {
    read_file_no_follow_inner(root, rel_path, Some(max_bytes))
}

fn validate_rel_path_no_follow(root: &Path, rel_path: &Path) -> io::Result<PathBuf> {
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
    Ok(cur)
}

fn read_file_no_follow_inner(
    root: &Path,
    rel_path: &Path,
    max_bytes: Option<u64>,
) -> io::Result<Vec<u8>> {
    let cur = validate_rel_path_no_follow(root, rel_path)?;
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

    let f = open_regular_nofollow(&cur)?;
    let mut data = Vec::new();
    match max_bytes {
        Some(limit) => f.take(limit).read_to_end(&mut data)?,
        None => {
            let mut f = f;
            f.read_to_end(&mut data)?
        }
    };
    Ok(data)
}

enum PatchContent {
    Missing,
    Symlink(String),
    Text(Vec<String>),
    Binary,
    Oversized(u64),
}

fn load_patch_content(root: &Path, rel: &str) -> io::Result<PatchContent> {
    let rel_path = Path::new(rel);
    let full = validate_rel_path_no_follow(root, rel_path)?;
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(PatchContent::Missing),
        Err(e) => return Err(e),
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(&full)?;
        return Ok(PatchContent::Symlink(target.display().to_string()));
    }
    if !ft.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("refusing to diff non-regular file {rel}"),
        ));
    }
    let size = meta.len();
    if size > MAX_PATCH_FILE_BYTES {
        return Ok(PatchContent::Oversized(size));
    }
    let bytes = read_file_no_follow_bounded(root, rel_path, MAX_PATCH_FILE_BYTES + 1)?;
    if bytes.len() as u64 > MAX_PATCH_FILE_BYTES {
        return Ok(PatchContent::Oversized(size));
    }
    if bytes.contains(&0) {
        return Ok(PatchContent::Binary);
    }
    match String::from_utf8(bytes) {
        Ok(text) => {
            let lines = text.lines().map(str::to_owned).collect();
            Ok(PatchContent::Text(lines))
        }
        Err(_) => Ok(PatchContent::Binary),
    }
}

fn append_bounded(out: &mut String, chunk: &str, truncated: &mut bool) -> bool {
    if out.len() + chunk.len() > MAX_PATCH_TOTAL_BYTES {
        let avail = MAX_PATCH_TOTAL_BYTES.saturating_sub(out.len());
        let mut cut = avail;
        while cut > 0 && !chunk.is_char_boundary(cut) {
            cut -= 1;
        }
        out.push_str(&chunk[..cut]);
        *truncated = true;
        return false;
    }
    out.push_str(chunk);
    true
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffOp<'a> {
    Same(&'a str),
    Del(&'a str),
    Add(&'a str),
}

fn compute_line_ops<'a>(old_lines: &'a [String], new_lines: &'a [String]) -> Vec<DiffOp<'a>> {
    let n = old_lines.len();
    let m = new_lines.len();
    if n.saturating_mul(m) > MAX_PATCH_LCS_CELLS {
        let mut ops = Vec::with_capacity(n + m);
        for line in old_lines {
            ops.push(DiffOp::Del(line.as_str()));
        }
        for line in new_lines {
            ops.push(DiffOp::Add(line.as_str()));
        }
        return ops;
    }

    let stride = m + 1;
    let mut dp = vec![0u32; (n + 1) * stride];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * stride + j] = if old_lines[i] == new_lines[j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }

    let mut ops = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if old_lines[i] == new_lines[j] {
            ops.push(DiffOp::Same(old_lines[i].as_str()));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            ops.push(DiffOp::Del(old_lines[i].as_str()));
            i += 1;
        } else {
            ops.push(DiffOp::Add(new_lines[j].as_str()));
            j += 1;
        }
    }
    while i < n {
        ops.push(DiffOp::Del(old_lines[i].as_str()));
        i += 1;
    }
    while j < m {
        ops.push(DiffOp::Add(new_lines[j].as_str()));
        j += 1;
    }
    ops
}

fn format_unified_text_diff(rel: &str, old_lines: &[String], new_lines: &[String]) -> String {
    let ops = compute_line_ops(old_lines, new_lines);
    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Same(_))).then_some(idx))
        .collect();
    if change_indices.is_empty() {
        return String::new();
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(UNIFIED_CONTEXT_LINES);
        let end = (idx + UNIFIED_CONTEXT_LINES + 1).min(ops.len());
        if let Some(last) = ranges.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            ranges.push((start, end));
        }
    }

    let old_label = if old_lines.is_empty() {
        "/dev/null".to_string()
    } else {
        format!("a/{rel}")
    };
    let new_label = if new_lines.is_empty() {
        "/dev/null".to_string()
    } else {
        format!("b/{rel}")
    };

    let mut out = String::new();
    let _ = writeln!(out, "--- {old_label}");
    let _ = writeln!(out, "+++ {new_label}");

    for (start, end) in ranges {
        let mut old_pos = 1usize;
        let mut new_pos = 1usize;
        for op in &ops[..start] {
            match op {
                DiffOp::Same(_) => {
                    old_pos += 1;
                    new_pos += 1;
                }
                DiffOp::Del(_) => old_pos += 1,
                DiffOp::Add(_) => new_pos += 1,
            }
        }
        let mut old_len = 0usize;
        let mut new_len = 0usize;
        for op in &ops[start..end] {
            match op {
                DiffOp::Same(_) => {
                    old_len += 1;
                    new_len += 1;
                }
                DiffOp::Del(_) => old_len += 1,
                DiffOp::Add(_) => new_len += 1,
            }
        }
        let old_hdr = if old_len == 0 {
            old_pos.saturating_sub(1)
        } else {
            old_pos
        };
        let new_hdr = if new_len == 0 {
            new_pos.saturating_sub(1)
        } else {
            new_pos
        };
        let _ = writeln!(out, "@@ -{old_hdr},{old_len} +{new_hdr},{new_len} @@");
        for op in &ops[start..end] {
            match op {
                DiffOp::Same(line) => {
                    let _ = writeln!(out, " {line}");
                }
                DiffOp::Del(line) => {
                    let _ = writeln!(out, "-{line}");
                }
                DiffOp::Add(line) => {
                    let _ = writeln!(out, "+{line}");
                }
            }
        }
    }
    out
}

/// Computes `diff_trees` plus a bounded unified text diff without following symlinks.
pub fn diff_trees_patch(
    base_root: &Path,
    target_root: &Path,
) -> io::Result<(Vec<DiffEntry>, String, bool)> {
    let entries = diff_trees(base_root, target_root)?;
    let mut patch = String::new();
    let mut truncated = false;

    for entry in &entries {
        if truncated {
            break;
        }
        let old_c = load_patch_content(base_root, &entry.path)?;
        let new_c = load_patch_content(target_root, &entry.path)?;
        let section = match (old_c, new_c) {
            (PatchContent::Text(o), PatchContent::Text(n)) => {
                format_unified_text_diff(&entry.path, &o, &n)
            }
            (PatchContent::Missing, PatchContent::Text(n)) => {
                format_unified_text_diff(&entry.path, &[], &n)
            }
            (PatchContent::Text(o), PatchContent::Missing) => {
                format_unified_text_diff(&entry.path, &o, &[])
            }
            (PatchContent::Oversized(sz), _) | (_, PatchContent::Oversized(sz)) => {
                format!("Oversized file {} ({sz} B) omitted\n", entry.path)
            }
            (PatchContent::Binary, _) | (_, PatchContent::Binary) => {
                format!(
                    "Binary files a/{} and b/{} differ\n",
                    entry.path, entry.path
                )
            }
            (PatchContent::Symlink(o), PatchContent::Symlink(n)) => {
                format!(
                    "symlink a/{} -> {o}\nsymlink b/{} -> {n}\n",
                    entry.path, entry.path
                )
            }
            (PatchContent::Missing, PatchContent::Symlink(n)) => {
                format!("symlink b/{} -> {n}\n", entry.path)
            }
            (PatchContent::Symlink(o), PatchContent::Missing) => {
                format!("symlink a/{} -> {o}\n", entry.path)
            }
            (PatchContent::Symlink(o), PatchContent::Text(n)) => {
                let mut s = format!("symlink a/{} -> {o}\n", entry.path);
                s.push_str(&format_unified_text_diff(&entry.path, &[], &n));
                s
            }
            (PatchContent::Text(o), PatchContent::Symlink(n)) => {
                let mut s = format_unified_text_diff(&entry.path, &o, &[]);
                let _ = writeln!(s, "symlink b/{} -> {n}", entry.path);
                s
            }
            (PatchContent::Missing, PatchContent::Missing) => String::new(),
        };
        if !section.is_empty() && !append_bounded(&mut patch, &section, &mut truncated) {
            break;
        }
    }

    Ok((entries, patch, truncated))
}

fn open_regular_nofollow(p: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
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

        // Relative source rejected.
        assert!(copy_tree_safe(Path::new("relative/dir"), &dst).is_err());

        // Symlinked root rejected.
        let link_parent = temp_dir("import-root-parent");
        let link_root = link_parent.join("sym");
        symlink(&src, &link_root).unwrap();
        let dst2 = temp_dir("import-dst2");
        assert!(copy_tree_safe(&link_root, &dst2).is_err());

        // Escaping symlink rejected.
        let bad_src = temp_dir("import-bad");
        symlink("../../etc/passwd", bad_src.join("escape")).unwrap();
        assert!(copy_tree_safe(&bad_src, &dst2).is_err());

        // Chained escaping symlink rejected.
        let chain_src = temp_dir("import-chain");
        fs::create_dir_all(chain_src.join("a/b")).unwrap();
        fs::create_dir_all(chain_src.join("x")).unwrap();
        symlink("../..", chain_src.join("a/b/l1")).unwrap();
        symlink("../a/b/l1/../../..", chain_src.join("x/l2")).unwrap();
        assert!(copy_tree_safe(&chain_src, &dst2).is_err());

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
        let _ = fs::remove_dir_all(&dst2);
        let _ = fs::remove_dir_all(&bad_src);
        let _ = fs::remove_dir_all(&chain_src);
        let _ = fs::remove_dir_all(link_root.parent().unwrap());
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

        // Oversized file omitted cleanly.
        let big = vec![b'a'; (MAX_PATCH_FILE_BYTES + 10) as usize];
        fs::write(target.join("big.txt"), &big).unwrap();
        let (_, patch2, _) = diff_trees_patch(&base, &target).unwrap();
        assert!(patch2.contains("Oversized file big.txt"));

        // Total patch truncation triggers cap.
        for i in 0..8 {
            let content: String = (0..1800)
                .map(|j| format!("line-{i}-{j:04}-abcdefghijklmnopqrstuvwxyz0123456789\n"))
                .collect();
            fs::write(target.join(format!("many-{i}.txt")), content).unwrap();
        }
        let (_, patch3, trunc3) = diff_trees_patch(&base, &target).unwrap();
        assert!(trunc3);
        assert!(patch3.len() <= MAX_PATCH_TOTAL_BYTES);

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&target);
    }
}
