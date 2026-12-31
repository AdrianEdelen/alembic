//! Streamed volume import and export handlers over the Control API socket.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use alembic_control_api::{
    ControlResponse, ControlResult, ImportFrame, call_unix_export, call_unix_import,
};
use alembic_gatekeeper::persist::O_NOFOLLOW;
use alembic_gatekeeper::{decode_hex_vec, encode_hex};
use serde::Serialize;
use state_btrfs::{
    MAX_TREE_DEPTH, STREAM_CHUNK_BYTES, classify_hostile_symlink, find_hostile_entries,
    open_regular_nofollow, validate_rel_path_strict,
};

use crate::cli::{CliError, GlobalOpts, ImportOpts};
use crate::client::{unwrap_response, write_json};
use crate::ignore::IgnoreMatcher;

struct ImportWalkCtx<'a> {
    matcher: &'a mut IgnoreMatcher,
    no_gitignore: bool,
    max_bytes: u64,
    max_entries: usize,
    entries: usize,
    bytes: u64,
    buf: Vec<u8>,
}

fn stream_dir_for_import(
    dir: &Path,
    prefix: &str,
    depth: usize,
    ctx: &mut ImportWalkCtx<'_>,
    emit: &mut dyn FnMut(&ImportFrame) -> io::Result<()>,
) -> io::Result<()> {
    if depth > MAX_TREE_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("directory nesting exceeds limit ({MAX_TREE_DEPTH})"),
        ));
    }
    let saved_rules = if ctx.no_gitignore {
        None
    } else {
        Some(ctx.matcher.push_gitignore_file(dir, prefix))
    };

    let res = (|| -> io::Result<()> {
        let mut names: Vec<_> = fs::read_dir(dir)?
            .map(|e| Ok(e?.file_name()))
            .collect::<io::Result<_>>()?;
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
            let mode = meta.mode();
            let is_dir = ft.is_dir();

            if ctx.matcher.is_ignored(&rel, is_dir) {
                continue;
            }
            if ctx.entries >= ctx.max_entries {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("import entry count exceeds limit ({})", ctx.max_entries),
                ));
            }
            if mode & 0o6000 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("refusing to import setuid/setgid entry {rel:?}"),
                ));
            }

            ctx.entries += 1;
            if is_dir {
                emit(&ImportFrame::Dir {
                    path: rel.clone(),
                    mode: mode & 0o777,
                })?;
                stream_dir_for_import(&full, &rel, depth + 1, ctx, emit)?;
            } else if ft.is_file() {
                let mut file = open_regular_nofollow(&full)?;
                let size = file.metadata()?.len();
                if ctx
                    .bytes
                    .checked_add(size)
                    .is_none_or(|total| total > ctx.max_bytes)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("import exceeds {} byte limit", ctx.max_bytes),
                    ));
                }
                emit(&ImportFrame::FileBegin {
                    path: rel.clone(),
                    mode: mode & 0o777,
                    size,
                })?;
                let mut sent = 0u64;
                loop {
                    let n = file.read(&mut ctx.buf)?;
                    if n == 0 {
                        break;
                    }
                    sent += n as u64;
                    if sent > size {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("file {rel:?} grew during import"),
                        ));
                    }
                    emit(&ImportFrame::FileChunk {
                        data_hex: encode_hex(&ctx.buf[..n]),
                    })?;
                }
                if sent != size {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("file {rel:?} changed size during import ({sent} != {size})"),
                    ));
                }
                ctx.bytes += sent;
                emit(&ImportFrame::FileEnd {})?;
            } else if ft.is_symlink() {
                let target = fs::read_link(&full)?;
                let target_str = target.to_str().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("non-UTF-8 symlink target at {rel:?}"),
                    )
                })?;
                if target_str.as_bytes().contains(&0) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("NUL byte in symlink target at {rel:?}"),
                    ));
                }
                if let Some(reason) = classify_hostile_symlink(depth, &target) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("refusing to import {reason} {rel:?} -> {target_str:?}"),
                    ));
                }
                emit(&ImportFrame::Symlink {
                    path: rel,
                    target: target_str.to_string(),
                })?;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("refusing to import special file {rel:?} (mode=0o{mode:o})"),
                ));
            }
        }
        Ok(())
    })();

    if let Some(saved) = saved_rules {
        ctx.matcher.truncate(saved);
    }
    res
}

pub(crate) fn handle_volumes_import<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    opts: ImportOpts,
) -> Result<(), CliError> {
    let root_meta = fs::symlink_metadata(&opts.host_dir)
        .map_err(|e| CliError::Io(format!("stat import dir {}: {e}", opts.host_dir.display())))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(CliError::Usage(format!(
            "import source {} must be a real directory (symlinks rejected)",
            opts.host_dir.display()
        )));
    }
    // Let the server enforce its configured TransferLimits ceiling instead of clamping client-side.
    let mut matcher = IgnoreMatcher::from_excludes(&opts.excludes);
    let mut ctx = ImportWalkCtx {
        matcher: &mut matcher,
        no_gitignore: opts.no_gitignore,
        max_bytes: opts.max_bytes.unwrap_or(u64::MAX),
        max_entries: opts.max_entries.unwrap_or(usize::MAX),
        entries: 0,
        bytes: 0,
        buf: vec![0u8; STREAM_CHUNK_BYTES],
    };

    let resp = call_unix_import(
        &global.socket,
        &opts.volume,
        opts.max_bytes,
        opts.max_entries,
        |emit| stream_dir_for_import(&opts.host_dir, "", 0, &mut ctx, emit),
    )
    .map_err(|e| {
        if matches!(
            e.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
        ) {
            CliError::PolicyDenied(e.to_string())
        } else {
            CliError::Io(format!("stream import to {}: {e}", global.socket.display()))
        }
    })?;

    let (snapshot, sent_entries, sent_bytes) = match unwrap_response(resp)? {
        ControlResult::ImportVolume {
            snapshot,
            entries,
            bytes,
            ..
        } => (snapshot, entries, bytes),
        other => {
            return Err(CliError::Io(format!(
                "unexpected ImportVolume response: {other:?}"
            )));
        }
    };
    if global.json {
        #[derive(Serialize)]
        struct ImportOut {
            volume: String,
            snapshot: String,
            entries: usize,
            bytes: u64,
        }
        return write_json(
            out,
            &ImportOut {
                volume: opts.volume,
                snapshot,
                entries: sent_entries,
                bytes: sent_bytes,
            },
        );
    }
    writeln!(
        out,
        "Imported '{}' -> snapshot '{snapshot}' ({sent_entries} entries, {sent_bytes} B)",
        opts.volume
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

struct ExportWriter {
    dest_root: PathBuf,
    created_root: bool,
    created_top_level: Vec<PathBuf>,
    entries: usize,
    bytes: u64,
    open_file: Option<(fs::File, u64, u64)>,
}

impl ExportWriter {
    fn prepare(dest_dir: &Path) -> Result<Self, CliError> {
        let created_root = match fs::symlink_metadata(dest_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(CliError::Usage(format!(
                        "export destination {} must be a real directory (symlinks rejected)",
                        dest_dir.display()
                    )));
                }
                let mut it = fs::read_dir(dest_dir).map_err(|e| {
                    CliError::Io(format!("read export dir {}: {e}", dest_dir.display()))
                })?;
                if it.next().is_some() {
                    return Err(CliError::Usage(format!(
                        "export destination {} must be empty",
                        dest_dir.display()
                    )));
                }
                false
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(dest_dir).map_err(|e| {
                    CliError::Io(format!("create export dir {}: {e}", dest_dir.display()))
                })?;
                true
            }
            Err(e) => {
                return Err(CliError::Io(format!(
                    "stat export dir {}: {e}",
                    dest_dir.display()
                )));
            }
        };
        Ok(Self {
            dest_root: dest_dir.to_path_buf(),
            created_root,
            created_top_level: Vec::new(),
            entries: 0,
            bytes: 0,
            open_file: None,
        })
    }

    fn resolve_target(&self, rel: &str) -> io::Result<(Vec<String>, PathBuf)> {
        let parts = validate_rel_path_strict(rel)?;
        let mut cur = self.dest_root.clone();
        for seg in &parts[..parts.len() - 1] {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    let ft = meta.file_type();
                    if ft.is_symlink() || !ft.is_dir() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "refusing to traverse symlink/non-dir ancestor {}",
                                cur.display()
                            ),
                        ));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(&cur)?;
                    fs::set_permissions(&cur, fs::Permissions::from_mode(0o755))?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok((parts.clone(), cur.join(&parts[parts.len() - 1])))
    }

    fn handle_frame(&mut self, frame: ControlResponse) -> io::Result<()> {
        match frame {
            ControlResponse::ExportDir { path, mode } => {
                if self.open_file.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export dir received inside open file",
                    ));
                }
                if mode & 0o6000 != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("refusing setuid/setgid export dir {path:?}"),
                    ));
                }
                let (parts, dst) = self.resolve_target(&path)?;
                fs::create_dir(&dst)?;
                fs::set_permissions(&dst, fs::Permissions::from_mode((mode & 0o777) | 0o700))?;
                if parts.len() == 1 {
                    self.created_top_level.push(dst);
                }
                self.entries = self.entries.saturating_add(1);
                Ok(())
            }
            ControlResponse::ExportFileBegin { path, mode, size } => {
                if self.open_file.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export file begin received inside open file",
                    ));
                }
                if mode & 0o6000 != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("refusing setuid/setgid export file {path:?}"),
                    ));
                }
                if self.bytes.checked_add(size).is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export byte counter overflow",
                    ));
                }
                let (parts, dst) = self.resolve_target(&path)?;
                let file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .custom_flags(O_NOFOLLOW)
                    .mode((mode & 0o777) | 0o200)
                    .open(&dst)?;
                if parts.len() == 1 {
                    self.created_top_level.push(dst);
                }
                self.entries += 1;
                self.open_file = Some((file, size, 0));
                Ok(())
            }
            ControlResponse::ExportFileChunk { data_hex } => {
                let bytes = decode_hex_vec(&data_hex)
                    .map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?;
                let Some((file, declared, written)) = self.open_file.as_mut() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export file chunk received without open file",
                    ));
                };
                let n = bytes.len() as u64;
                if written.checked_add(n).is_none_or(|w| w > *declared) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export file chunk exceeds declared size",
                    ));
                }
                file.write_all(&bytes)?;
                *written += n;
                self.bytes += n;
                Ok(())
            }
            ControlResponse::ExportFileEnd {} => {
                let Some((_file, declared, written)) = self.open_file.take() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export file end received without open file",
                    ));
                };
                if written != declared {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("export file truncated ({written} != {declared})"),
                    ));
                }
                Ok(())
            }
            ControlResponse::ExportSymlink { path, target } => {
                if self.open_file.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export symlink received inside open file",
                    ));
                }
                if target.as_bytes().contains(&0) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export symlink target contains NUL byte",
                    ));
                }
                let (parts, dst) = self.resolve_target(&path)?;
                let parent_depth = parts.len() - 1;
                if let Some(reason) = classify_hostile_symlink(parent_depth, Path::new(&target)) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("refusing to export {reason} {path:?} -> {target:?}"),
                    ));
                }
                std::os::unix::fs::symlink(&target, &dst)?;
                if parts.len() == 1 {
                    self.created_top_level.push(dst);
                }
                self.entries = self.entries.saturating_add(1);
                Ok(())
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected export frame: {other:?}"),
            )),
        }
    }

    fn rollback(&mut self) {
        self.open_file.take();
        if self.created_root {
            let _ = fs::remove_dir_all(&self.dest_root);
        } else {
            for p in self.created_top_level.drain(..) {
                let _ = if p.is_dir() {
                    fs::remove_dir_all(&p)
                } else {
                    fs::remove_file(&p)
                };
            }
        }
    }
}

pub(crate) fn handle_volumes_export<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    volume: String,
    dest_dir: PathBuf,
    snapshot: Option<String>,
) -> Result<(), CliError> {
    let mut writer = ExportWriter::prepare(&dest_dir)?;
    let call_res = call_unix_export(&global.socket, &volume, snapshot.as_deref(), |frame| {
        writer.handle_frame(frame)
    });
    let resp = match call_res {
        Ok(r) => r,
        Err(e) => {
            writer.rollback();
            return Err(CliError::Io(format!(
                "stream export from {}: {e}",
                global.socket.display()
            )));
        }
    };
    if writer.open_file.is_some() {
        writer.rollback();
        return Err(CliError::Io("export ended with unterminated file".into()));
    }
    let (snap_id, entries, bytes) = match unwrap_response(resp) {
        Ok(ControlResult::ExportVolume {
            snapshot,
            entries,
            bytes,
            ..
        }) => (snapshot, entries, bytes),
        Ok(other) => {
            writer.rollback();
            return Err(CliError::Io(format!(
                "unexpected ExportVolume response: {other:?}"
            )));
        }
        Err(err) => {
            writer.rollback();
            return Err(err);
        }
    };
    // Defense-in-depth: catch chained-relative symlink escapes or loops before returning success.
    match find_hostile_entries(&dest_dir) {
        Ok(hostile) if !hostile.is_empty() => {
            writer.rollback();
            return Err(CliError::PolicyDenied(format!(
                "exported tree contains hostile entries: {}",
                hostile.join(", ")
            )));
        }
        Err(e) => {
            writer.rollback();
            return Err(CliError::Io(format!(
                "verify exported tree {}: {e}",
                dest_dir.display()
            )));
        }
        Ok(_) => {}
    }
    if global.json {
        #[derive(Serialize)]
        struct ExportOut {
            volume: String,
            snapshot: String,
            dest_dir: String,
            entries: usize,
            bytes: u64,
        }
        return write_json(
            out,
            &ExportOut {
                volume,
                snapshot: snap_id,
                dest_dir: dest_dir.display().to_string(),
                entries,
                bytes,
            },
        );
    }
    writeln!(
        out,
        "Exported '{volume}' ({snap_id}) -> {} ({entries} entries, {bytes} B)",
        dest_dir.display()
    )
    .map_err(|e| CliError::Io(e.to_string()))
}
