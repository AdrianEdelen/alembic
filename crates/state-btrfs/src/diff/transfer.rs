//! Safe streaming volume import staging, export walker, and safe tree copy primitives.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use alembic_gatekeeper::persist::O_NOFOLLOW;

use crate::diff::hostile::{classify_hostile_symlink, find_hostile_entries};
use crate::diff::{
    MAX_DIFF_DEPTH, MAX_DIFF_ENTRIES, MAX_IMPORT_BYTES, MAX_IMPORT_ENTRIES, STREAM_CHUNK_BYTES,
    open_regular_nofollow,
};

/// Size and entry-count bounds applied to streamed volume import and export transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferLimits {
    pub max_bytes: u64,
    pub max_entries: usize,
}

impl Default for TransferLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_IMPORT_BYTES,
            max_entries: MAX_IMPORT_ENTRIES,
        }
    }
}

impl TransferLimits {
    /// Tighten `self` so neither limit exceeds `ceiling` (and zero falls back to ceiling).
    pub fn clamp_to(&self, ceiling: Self) -> Self {
        Self {
            max_bytes: if self.max_bytes == 0 {
                ceiling.max_bytes
            } else {
                self.max_bytes.min(ceiling.max_bytes)
            },
            max_entries: if self.max_entries == 0 {
                ceiling.max_entries
            } else {
                self.max_entries.min(ceiling.max_entries)
            },
        }
    }
}

/// Strictly validate a normalized relative transfer path (forward-slash separated).
/// Rejects empty paths, leading `/`, NUL bytes, empty segments (`a//b`), `.`, `..`,
/// backslashes, and nesting beyond `MAX_DIFF_DEPTH`.
pub fn validate_rel_path_strict(rel: &str) -> io::Result<Vec<String>> {
    if rel.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "transfer path must not be empty",
        ));
    }
    if rel.starts_with('/') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("transfer path must be relative: {rel:?}"),
        ));
    }
    if rel.as_bytes().contains(&0) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "transfer path must not contain NUL bytes",
        ));
    }
    if rel.contains('\\') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("transfer path must not contain backslashes: {rel:?}"),
        ));
    }
    let mut parts = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("disallowed segment {seg:?} in transfer path {rel:?}"),
            ));
        }
        parts.push(seg.to_string());
    }
    if parts.len() > MAX_DIFF_DEPTH {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("transfer path nesting exceeds limit ({MAX_DIFF_DEPTH})"),
        ));
    }
    Ok(parts)
}

struct OpenStagingFile {
    file: File,
    declared_size: u64,
    written: u64,
}

/// Safe incremental writer for a streamed volume import into a fresh staging directory.
/// Rejects traversal, overwrites, symlinks in ancestor paths, setuid/setgid bits,
/// absolute/root-escaping symlinks, and byte/entry cap violations.
pub struct ImportStagingWriter {
    root: PathBuf,
    limits: TransferLimits,
    entries: usize,
    bytes: u64,
    open_file: Option<OpenStagingFile>,
}

impl ImportStagingWriter {
    pub fn new(root: PathBuf, limits: TransferLimits) -> io::Result<Self> {
        let meta = fs::symlink_metadata(&root)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("staging root {} is not a real directory", root.display()),
            ));
        }
        Ok(Self {
            root,
            limits,
            entries: 0,
            bytes: 0,
            open_file: None,
        })
    }

    fn ensure_no_open_file(&self) -> io::Result<()> {
        if self.open_file.is_some() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "previous file stream was not ended before next entry",
            ));
        }
        Ok(())
    }

    fn count_entry(&mut self) -> io::Result<()> {
        if self.entries >= self.limits.max_entries {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "import entry count exceeds limit ({})",
                    self.limits.max_entries
                ),
            ));
        }
        self.entries += 1;
        Ok(())
    }

    fn resolve_parent_no_symlink(
        &self,
        parts: &[String],
        create_missing: bool,
    ) -> io::Result<PathBuf> {
        let mut cur = self.root.clone();
        for seg in &parts[..parts.len() - 1] {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    let ft = meta.file_type();
                    if ft.is_symlink() || !ft.is_dir() {
                        return Err(io::Error::new(
                            ErrorKind::InvalidData,
                            format!(
                                "refusing to traverse non-directory/symlink ancestor {}",
                                cur.display()
                            ),
                        ));
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound && create_missing => {
                    fs::create_dir(&cur)?;
                    fs::set_permissions(&cur, fs::Permissions::from_mode(0o755))?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(cur.join(&parts[parts.len() - 1]))
    }

    pub fn add_dir(&mut self, rel: &str, mode: u32) -> io::Result<()> {
        self.ensure_no_open_file()?;
        if mode & 0o6000 != 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("refusing to import setuid/setgid directory {rel:?}"),
            ));
        }
        let parts = validate_rel_path_strict(rel)?;
        self.count_entry()?;
        let dst = self.resolve_parent_no_symlink(&parts, true)?;
        fs::create_dir(&dst)?;
        fs::set_permissions(&dst, fs::Permissions::from_mode((mode & 0o777) | 0o700))?;
        Ok(())
    }

    pub fn begin_file(&mut self, rel: &str, mode: u32, declared_size: u64) -> io::Result<()> {
        self.ensure_no_open_file()?;
        if mode & 0o6000 != 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("refusing to import setuid/setgid file {rel:?}"),
            ));
        }
        let parts = validate_rel_path_strict(rel)?;
        self.count_entry()?;
        if self
            .bytes
            .checked_add(declared_size)
            .is_none_or(|total| total > self.limits.max_bytes)
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("import exceeds {} byte limit", self.limits.max_bytes),
            ));
        }
        let dst = self.resolve_parent_no_symlink(&parts, true)?;
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(O_NOFOLLOW)
            .mode((mode & 0o777) | 0o200)
            .open(&dst)?;
        self.open_file = Some(OpenStagingFile {
            file,
            declared_size,
            written: 0,
        });
        Ok(())
    }

    pub fn write_file_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        let Some(ref mut open) = self.open_file else {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "received file chunk with no active file stream",
            ));
        };
        let chunk_len = data.len() as u64;
        if open
            .written
            .checked_add(chunk_len)
            .is_none_or(|n| n > open.declared_size)
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "file chunk exceeds declared size ({} bytes)",
                    open.declared_size
                ),
            ));
        }
        if self
            .bytes
            .checked_add(chunk_len)
            .is_none_or(|total| total > self.limits.max_bytes)
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("import exceeds {} byte limit", self.limits.max_bytes),
            ));
        }
        open.file.write_all(data)?;
        open.written += chunk_len;
        self.bytes += chunk_len;
        Ok(())
    }

    pub fn end_file(&mut self) -> io::Result<()> {
        let Some(open) = self.open_file.take() else {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "received file end with no active file stream",
            ));
        };
        if open.written != open.declared_size {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "file stream truncated: expected {} bytes, got {}",
                    open.declared_size, open.written
                ),
            ));
        }
        Ok(())
    }

    pub fn add_symlink(&mut self, rel: &str, target: &str) -> io::Result<()> {
        self.ensure_no_open_file()?;
        if target.as_bytes().contains(&0) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "symlink target must not contain NUL bytes",
            ));
        }
        let parts = validate_rel_path_strict(rel)?;
        let parent_depth = parts.len() - 1;
        if let Some(reason) = classify_hostile_symlink(parent_depth, Path::new(target)) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("refusing to import {reason} {rel:?} -> {target:?}"),
            ));
        }
        self.count_entry()?;
        let dst = self.resolve_parent_no_symlink(&parts, true)?;
        symlink(target, &dst)?;
        Ok(())
    }

    pub fn finish(self) -> io::Result<(usize, u64)> {
        self.ensure_no_open_file()?;
        Ok((self.entries, self.bytes))
    }
}

/// Event emitted while streaming a sealed snapshot out over the Control API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportEvent {
    Dir { path: String, mode: u32 },
    FileBegin { path: String, mode: u32, size: u64 },
    FileChunk(Vec<u8>),
    FileEnd,
    Symlink { path: String, target: String },
}

/// Deterministically walk `root` for host-side export, running `find_hostile_entries` up front
/// to reject special files, setuid/setgid bits, absolute/escaping/chained symlinks, and loops
/// before emitting any data. Safe intra-volume relative symlinks are emitted as
/// `ExportEvent::Symlink`.
pub fn walk_export_tree<F, E>(
    root: &Path,
    limits: TransferLimits,
    mut emit: F,
) -> std::result::Result<(usize, u64), E>
where
    F: FnMut(ExportEvent) -> std::result::Result<(), E>,
    E: From<io::Error>,
{
    let root_meta = fs::symlink_metadata(root).map_err(E::from)?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(E::from(io::Error::new(
            ErrorKind::InvalidInput,
            format!("export root {} is not a real directory", root.display()),
        )));
    }
    let hostile = find_hostile_entries(root).map_err(E::from)?;
    if !hostile.is_empty() {
        return Err(E::from(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "refusing to export tree with hostile entries: {}",
                hostile.join(", ")
            ),
        )));
    }
    let mut ctx = ExportWalkCtx {
        limits,
        entries: 0,
        bytes: 0,
        buf: vec![0u8; STREAM_CHUNK_BYTES],
    };
    walk_export_dir(root, "", 0, &mut ctx, &mut emit)?;
    Ok((ctx.entries, ctx.bytes))
}

struct ExportWalkCtx {
    limits: TransferLimits,
    entries: usize,
    bytes: u64,
    buf: Vec<u8>,
}

fn walk_export_dir<F, E>(
    dir: &Path,
    prefix: &str,
    depth: usize,
    ctx: &mut ExportWalkCtx,
    emit: &mut F,
) -> std::result::Result<(), E>
where
    F: FnMut(ExportEvent) -> std::result::Result<(), E>,
    E: From<io::Error>,
{
    if depth > MAX_DIFF_DEPTH {
        return Err(E::from(io::Error::new(
            ErrorKind::InvalidData,
            format!("directory nesting exceeds limit ({MAX_DIFF_DEPTH})"),
        )));
    }
    let mut names: Vec<_> = fs::read_dir(dir)
        .map_err(E::from)?
        .map(|e| Ok(e?.file_name()))
        .collect::<io::Result<_>>()
        .map_err(E::from)?;
    names.sort();

    for name in names {
        if ctx.entries >= ctx.limits.max_entries {
            return Err(E::from(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "export entry count exceeds limit ({})",
                    ctx.limits.max_entries
                ),
            )));
        }
        let name_str = name.to_string_lossy();
        let rel = if prefix.is_empty() {
            name_str.into_owned()
        } else {
            format!("{prefix}/{name_str}")
        };
        let full = dir.join(&name);
        let meta = fs::symlink_metadata(&full).map_err(E::from)?;
        let ft = meta.file_type();
        let mode = meta.mode();
        if ft.is_symlink() {
            let target = fs::read_link(&full).map_err(E::from)?;
            let target_str = target.to_str().ok_or_else(|| {
                E::from(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("non-UTF-8 symlink target at {rel:?}"),
                ))
            })?;
            if target_str.as_bytes().contains(&0) {
                return Err(E::from(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("NUL byte in symlink target at {rel:?}"),
                )));
            }
            if let Some(reason) = classify_hostile_symlink(depth, &target) {
                return Err(E::from(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("refusing to export {reason} {rel:?} -> {target_str:?}"),
                )));
            }
            ctx.entries += 1;
            emit(ExportEvent::Symlink {
                path: rel,
                target: target_str.to_string(),
            })?;
            continue;
        }
        if !ft.is_dir() && !ft.is_file() {
            return Err(E::from(io::Error::new(
                ErrorKind::InvalidData,
                format!("refusing to export special file {rel:?} (mode=0o{mode:o})"),
            )));
        }
        if mode & 0o6000 != 0 {
            return Err(E::from(io::Error::new(
                ErrorKind::InvalidData,
                format!("refusing to export setuid/setgid entry {rel:?}"),
            )));
        }
        ctx.entries += 1;
        if ft.is_dir() {
            emit(ExportEvent::Dir {
                path: rel.clone(),
                mode: mode & 0o777,
            })?;
            walk_export_dir(&full, &rel, depth + 1, ctx, emit)?;
        } else {
            let mut file = open_regular_nofollow(&full).map_err(E::from)?;
            let size = file.metadata().map_err(E::from)?.len();
            if ctx
                .bytes
                .checked_add(size)
                .is_none_or(|total| total > ctx.limits.max_bytes)
            {
                return Err(E::from(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("export exceeds {} byte limit", ctx.limits.max_bytes),
                )));
            }
            emit(ExportEvent::FileBegin {
                path: rel.clone(),
                mode: mode & 0o777,
                size,
            })?;
            let mut sent = 0u64;
            loop {
                let n = file.read(&mut ctx.buf).map_err(E::from)?;
                if n == 0 {
                    break;
                }
                sent += n as u64;
                if sent > size {
                    return Err(E::from(io::Error::new(
                        ErrorKind::InvalidData,
                        format!("export file {rel:?} grew during read"),
                    )));
                }
                emit(ExportEvent::FileChunk(ctx.buf[..n].to_vec()))?;
            }
            if sent != size {
                return Err(E::from(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("export file {rel:?} changed size during read ({sent} != {size})"),
                )));
            }
            ctx.bytes += sent;
            emit(ExportEvent::FileEnd)?;
        }
    }
    Ok(())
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
