//! Host-side tree diffing, bounded unified text patches, and symlink-safe file reads.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use alembic_gatekeeper::persist::{O_NOFOLLOW, O_NONBLOCK};
use serde::{Deserialize, Serialize};

use crate::diff::{MAX_DIFF_DEPTH, MAX_DIFF_ENTRIES, MAX_PATCH_FILE_BYTES, MAX_PATCH_TOTAL_BYTES};

const MAX_COMPARE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PATCH_LCS_CELLS: usize = 2_000_000;
const UNIFIED_CONTEXT_LINES: usize = 3;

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

/// Pure host-side recursive diff between two trees.
/// Never follows symlinks, so guest symlinks cannot escape either root.
pub fn diff_trees(base_root: &Path, target_root: &Path) -> io::Result<Vec<DiffEntry>> {
    let mut base_entries = BTreeMap::new();
    let mut target_entries = BTreeMap::new();
    collect_tree(base_root, "", 0, &mut base_entries)?;
    collect_tree(target_root, "", 0, &mut target_entries)?;

    // Linear two-iterator merge over sorted BTreeMaps (zero extra BTreeSet allocation).
    let mut base_it = base_entries.into_iter().peekable();
    let mut target_it = target_entries.into_iter().peekable();
    let mut buf1 = vec![0u8; 16 * 1024];
    let mut buf2 = vec![0u8; 16 * 1024];
    let mut diffs = Vec::new();
    loop {
        match (base_it.peek(), target_it.peek()) {
            (None, None) => break,
            (Some(_), None) => {
                let (rel, old_e) = base_it.next().unwrap();
                diffs.push(DiffEntry {
                    kind: DiffKind::Deleted,
                    path: rel,
                    old_size: Some(old_e.size()),
                    new_size: None,
                });
            }
            (None, Some(_)) => {
                let (rel, new_e) = target_it.next().unwrap();
                diffs.push(DiffEntry {
                    kind: DiffKind::Added,
                    path: rel,
                    old_size: None,
                    new_size: Some(new_e.size()),
                });
            }
            (Some((bk, _)), Some((tk, _))) => match bk.cmp(tk) {
                std::cmp::Ordering::Less => {
                    let (rel, old_e) = base_it.next().unwrap();
                    diffs.push(DiffEntry {
                        kind: DiffKind::Deleted,
                        path: rel,
                        old_size: Some(old_e.size()),
                        new_size: None,
                    });
                }
                std::cmp::Ordering::Greater => {
                    let (rel, new_e) = target_it.next().unwrap();
                    diffs.push(DiffEntry {
                        kind: DiffKind::Added,
                        path: rel,
                        old_size: None,
                        new_size: Some(new_e.size()),
                    });
                }
                std::cmp::Ordering::Equal => {
                    let (rel, old_e) = base_it.next().unwrap();
                    let (_, new_e) = target_it.next().unwrap();
                    if entries_differ(&old_e, &new_e, &mut buf1, &mut buf2)? {
                        diffs.push(DiffEntry {
                            kind: DiffKind::Modified,
                            path: rel,
                            old_size: Some(old_e.size()),
                            new_size: Some(new_e.size()),
                        });
                    }
                }
            },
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

fn entries_differ(
    a: &TreeEntry,
    b: &TreeEntry,
    buf1: &mut [u8],
    buf2: &mut [u8],
) -> io::Result<bool> {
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
            files_differ(p1, p2, buf1, buf2)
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

pub fn open_regular_nofollow(p: &Path) -> io::Result<File> {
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

fn files_differ(p1: &Path, p2: &Path, buf1: &mut [u8], buf2: &mut [u8]) -> io::Result<bool> {
    let mut f1 = open_regular_nofollow(p1)?;
    let mut f2 = open_regular_nofollow(p2)?;
    let m1 = f1.metadata()?;
    let m2 = f2.metadata()?;
    // Kernel-authoritative identical inode fast-path (never skip based on forgeable mtime).
    if m1.dev() == m2.dev() && m1.ino() == m2.ino() {
        return Ok(false);
    }
    loop {
        let n1 = read_chunk(&mut f1, buf1)?;
        let n2 = read_chunk(&mut f2, buf2)?;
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
