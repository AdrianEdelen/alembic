//! Hostile entry scanner (special files, setuid/setgid, escaping or looping symlinks).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::diff::{MAX_DIFF_DEPTH, MAX_DIFF_ENTRIES};

const MAX_SYMLINK_HOPS: usize = 40;
const MAX_SYMLINK_PENDING_COMPONENTS: usize = 4096;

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

pub(crate) fn classify_hostile_symlink(parent_depth: usize, target: &Path) -> Option<&'static str> {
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
