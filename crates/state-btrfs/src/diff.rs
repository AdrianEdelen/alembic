use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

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
}

impl TreeEntry {
    fn size(&self) -> u64 {
        match self {
            TreeEntry::File { size, .. } | TreeEntry::Symlink { size, .. } => *size,
        }
    }
}

/// Pure host-side recursive diff between two trees.
/// Never follows symlinks, so guest symlinks cannot escape either root.
pub fn diff_trees(base_root: &Path, target_root: &Path) -> io::Result<Vec<DiffEntry>> {
    let mut base_entries = BTreeMap::new();
    let mut target_entries = BTreeMap::new();
    collect_tree(base_root, "", &mut base_entries)?;
    collect_tree(target_root, "", &mut target_entries)?;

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

fn collect_tree(dir: &Path, prefix: &str, out: &mut BTreeMap<String, TreeEntry>) -> io::Result<()> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        names.push(entry.file_name());
    }
    names.sort();

    for name in names {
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
            collect_tree(&full, &rel, out)?;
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
            files_differ(p1, p2)
        }
        (TreeEntry::Symlink { target: t1, .. }, TreeEntry::Symlink { target: t2, .. }) => {
            Ok(t1 != t2)
        }
        _ => Ok(true),
    }
}

fn files_differ(p1: &Path, p2: &Path) -> io::Result<bool> {
    let mut f1 = File::open(p1)?;
    let mut f2 = File::open(p2)?;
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
