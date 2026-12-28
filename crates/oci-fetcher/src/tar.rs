//! Pure-Rust `#![forbid(unsafe_code)]` safe POSIX `ustar` tar unpacker and test archive writer.
//!
//! Security invariants enforced on every tar member:
//! - Hard caps on total files, total unpacked bytes, and path depth.
//! - Rejects empty paths, absolute paths, `..` traversal components, and NUL bytes.
//! - Rejects hostile member types (FIFOs, char/block devices, unknown typeflags) and any
//!   setuid/setgid mode bits (`mode & 0o6000 != 0`).
//! - Rejects absolute symlink/hardlink targets and any relative symlink/hardlink that lexically
//!   escapes `dest_rootfs`.
//! - Supports OCI whiteout files (`.wh.<name>` and `.wh..wh..opq`).
//! - Never follows symlinks on the host (`symlink_metadata` + `O_NOFOLLOW`).

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use crate::OciError;

#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o400000;

const BLOCK_SIZE: usize = 512;
const MAX_EXTENDED_HEADER_BYTES: u64 = 64 * 1024;
const MAX_SYMLINK_EXPANSIONS: usize = 40;
const MAX_SYMLINK_QUEUE: usize = 4096;
const WHITEOUT_PREFIX: &str = ".wh.";
const WHITEOUT_OPAQUE: &str = ".wh..wh..opq";

pub const DEFAULT_MAX_FILES: usize = 20_000;
pub const DEFAULT_MAX_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TarLimits {
    pub max_files: usize,
    pub max_bytes: u64,
    pub max_depth: usize,
}

impl Default for TarLimits {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_FILES,
            max_bytes: DEFAULT_MAX_BYTES,
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnpackStats {
    pub files: usize,
    pub dirs: usize,
    pub symlinks: usize,
    pub hardlinks: usize,
    pub whiteouts: usize,
    pub bytes: u64,
}

impl UnpackStats {
    pub fn total_entries(&self) -> usize {
        self.files + self.dirs + self.symlinks + self.hardlinks + self.whiteouts
    }

    pub fn merge(&mut self, other: &UnpackStats) {
        self.files += other.files;
        self.dirs += other.dirs;
        self.symlinks += other.symlinks;
        self.hardlinks += other.hardlinks;
        self.whiteouts += other.whiteouts;
        self.bytes += other.bytes;
    }
}

/// Unpack a POSIX `ustar` tar stream safely into `dest_rootfs` with default security limits.
pub fn unpack_oci_tar<R: Read>(reader: R, dest_rootfs: &Path) -> Result<UnpackStats, OciError> {
    unpack_oci_tar_with_limits(reader, dest_rootfs, TarLimits::default())
}

/// Unpack a POSIX `ustar` tar stream safely into `dest_rootfs` with explicit security limits.
pub fn unpack_oci_tar_with_limits<R: Read>(
    mut reader: R,
    dest_rootfs: &Path,
    limits: TarLimits,
) -> Result<UnpackStats, OciError> {
    ensure_dest_root(dest_rootfs)?;

    let mut stats = UnpackStats::default();
    let mut header = [0u8; BLOCK_SIZE];
    let mut consecutive_zeros = 0u8;

    let mut global_pax = PaxOverrides::default();
    let mut next_pax = PaxOverrides::default();
    let mut gnu_long_name: Option<String> = None;
    let mut gnu_long_link: Option<String> = None;

    loop {
        match read_block(&mut reader, &mut header)? {
            ReadBlock::Eof => break,
            ReadBlock::Zero => {
                consecutive_zeros += 1;
                if consecutive_zeros >= 2 {
                    break;
                }
                continue;
            }
            ReadBlock::Data => {
                consecutive_zeros = 0;
            }
        }

        verify_checksum(&header)?;

        let typeflag = header[156];
        let mode = parse_octal(&header[100..108])? as u32;
        let raw_size = parse_size(&header[124..136])?;

        // Handle GNU LongName ('L'), GNU LongLink ('K'), PAX extended ('x'), and global PAX ('g').
        match typeflag {
            b'L' => {
                let text = read_bounded_meta_string(&mut reader, raw_size, "GNU LongName")?;
                gnu_long_name = Some(text);
                continue;
            }
            b'K' => {
                let text = read_bounded_meta_string(&mut reader, raw_size, "GNU LongLink")?;
                gnu_long_link = Some(text);
                continue;
            }
            b'x' => {
                let raw = read_bounded_meta_bytes(&mut reader, raw_size, "PAX extended header")?;
                parse_pax_records(&raw, &mut next_pax)?;
                continue;
            }
            b'g' => {
                let raw = read_bounded_meta_bytes(&mut reader, raw_size, "PAX global header")?;
                parse_pax_records(&raw, &mut global_pax)?;
                continue;
            }
            _ => {}
        }

        let size = next_pax.size.or(global_pax.size).unwrap_or(raw_size);

        let raw_path = if let Some(p) = next_pax.path.take() {
            p
        } else if let Some(p) = gnu_long_name.take() {
            p
        } else if let Some(p) = global_pax.path.clone() {
            p
        } else {
            extract_ustar_path(&header)?
        };

        let raw_link = if let Some(l) = next_pax.linkpath.take() {
            l
        } else if let Some(l) = gnu_long_link.take() {
            l
        } else if let Some(l) = global_pax.linkpath.clone() {
            l
        } else {
            extract_header_str(&header[157..257], "linkname")?
        };
        next_pax = PaxOverrides::default();

        // Fail closed on setuid/setgid bits on every tar entry.
        if mode & 0o6000 != 0 {
            return Err(OciError::Tar(format!(
                "refusing entry {raw_path:?} with setuid/setgid mode 0o{mode:o}"
            )));
        }

        // Reject hostile special member types explicitly before touching the filesystem.
        match typeflag {
            b'0' | b'\0' | b'1' | b'2' | b'5' => {}
            b'3' => {
                return Err(OciError::Tar(format!(
                    "refusing character device entry {raw_path:?}"
                )));
            }
            b'4' => {
                return Err(OciError::Tar(format!(
                    "refusing block device entry {raw_path:?}"
                )));
            }
            b'6' => {
                return Err(OciError::Tar(format!("refusing FIFO entry {raw_path:?}")));
            }
            other => {
                return Err(OciError::Tar(format!(
                    "refusing unsupported tar typeflag 0x{other:02x} for {raw_path:?}"
                )));
            }
        }

        let is_dir = typeflag == b'5';
        let components = validate_member_path(&raw_path, is_dir, limits.max_depth)?;
        if components.is_empty() {
            // Root directory entry (`.` or `./`).
            if size > 0 {
                return Err(OciError::Tar(format!(
                    "root directory entry {raw_path:?} must have zero payload size"
                )));
            }
            continue;
        }

        let leaf = components
            .last()
            .expect("non-empty validated components has leaf");
        let parent_components = &components[..components.len() - 1];

        // Enforce file count cap across all entries including whiteouts (prevents whiteout DoS).
        if stats.total_entries() >= limits.max_files {
            return Err(OciError::Tar(format!(
                "tar entry count exceeds limit ({})",
                limits.max_files
            )));
        }

        // Handle OCI whiteouts (`.wh..wh..opq` and `.wh.<name>`).
        if leaf == WHITEOUT_OPAQUE || leaf.starts_with(WHITEOUT_PREFIX) {
            if !matches!(typeflag, b'0' | b'\0') {
                return Err(OciError::Tar(format!(
                    "OCI whiteout entry {raw_path:?} must be a regular file"
                )));
            }
            if size > 0 {
                skip_padded_payload(&mut reader, size)?;
            }
            let parent_dir = ensure_parent_dirs(dest_rootfs, parent_components)?;
            if leaf == WHITEOUT_OPAQUE {
                clear_directory_contents(&parent_dir)?;
            } else {
                let target_name = leaf
                    .strip_prefix(WHITEOUT_PREFIX)
                    .expect("starts_with whiteout prefix");
                if target_name.is_empty()
                    || target_name == "."
                    || target_name == ".."
                    || target_name.contains(['/', '\0'])
                {
                    return Err(OciError::Tar(format!(
                        "invalid OCI whiteout target {raw_path:?}"
                    )));
                }
                let victim = parent_dir.join(target_name);
                remove_entry_if_exists(&victim)?;
            }
            stats.whiteouts += 1;
            continue;
        }

        let parent_dir = ensure_parent_dirs(dest_rootfs, parent_components)?;
        let full_path = parent_dir.join(leaf);

        match typeflag {
            b'5' => {
                if size > 0 {
                    return Err(OciError::Tar(format!(
                        "directory entry {raw_path:?} has non-zero size {size}"
                    )));
                }
                create_safe_dir(&full_path, mode)?;
                stats.dirs += 1;
            }
            b'0' | b'\0' => {
                let next_bytes = stats.bytes.checked_add(size).ok_or_else(|| {
                    OciError::Tar("tar unpacked byte counter overflowed".to_string())
                })?;
                if next_bytes > limits.max_bytes {
                    return Err(OciError::Tar(format!(
                        "unpacked size {next_bytes} exceeds limit ({} bytes)",
                        limits.max_bytes
                    )));
                }
                write_safe_regular_file(&mut reader, &full_path, size, mode)?;
                stats.files += 1;
                stats.bytes = next_bytes;
            }
            b'2' => {
                if size > 0 {
                    return Err(OciError::Tar(format!(
                        "symlink entry {raw_path:?} has non-zero size {size}"
                    )));
                }
                validate_symlink_target(&raw_link, parent_components.len())?;
                remove_entry_if_exists(&full_path)?;
                symlink(&raw_link, &full_path)?;
                stats.symlinks += 1;
            }
            b'1' => {
                if size > 0 {
                    return Err(OciError::Tar(format!(
                        "hardlink entry {raw_path:?} has non-zero size {size}"
                    )));
                }
                let target_components = validate_member_path(&raw_link, false, limits.max_depth)?;
                if target_components.is_empty() {
                    return Err(OciError::Tar(format!(
                        "hardlink entry {raw_path:?} has empty target"
                    )));
                }
                let target_full = resolve_existing_regular_file(dest_rootfs, &target_components)?;
                remove_entry_if_exists(&full_path)?;
                fs::hard_link(&target_full, &full_path)?;
                stats.hardlinks += 1;
            }
            _ => unreachable!("typeflag validated above"),
        }
    }

    if stats.symlinks > 0 {
        verify_no_chained_symlink_escapes(dest_rootfs)?;
    }

    Ok(stats)
}

#[derive(Default)]
struct PaxOverrides {
    path: Option<String>,
    linkpath: Option<String>,
    size: Option<u64>,
}

enum ReadBlock {
    Eof,
    Zero,
    Data,
}

fn read_block<R: Read>(reader: &mut R, buf: &mut [u8; BLOCK_SIZE]) -> Result<ReadBlock, OciError> {
    let mut read = 0;
    while read < BLOCK_SIZE {
        match reader.read(&mut buf[read..]) {
            Ok(0) if read == 0 => return Ok(ReadBlock::Eof),
            Ok(0) => {
                return Err(OciError::Tar(
                    "unexpected EOF inside 512-byte tar header block".to_string(),
                ));
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(OciError::Io(e)),
        }
    }
    if buf.iter().all(|&b| b == 0) {
        Ok(ReadBlock::Zero)
    } else {
        Ok(ReadBlock::Data)
    }
}

fn verify_checksum(header: &[u8; BLOCK_SIZE]) -> Result<(), OciError> {
    let expected = parse_octal(&header[148..156])?;
    let mut unsigned_sum: u64 = 0;
    for (idx, &b) in header.iter().enumerate() {
        let val = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum += u64::from(val);
    }
    if unsigned_sum != expected {
        return Err(OciError::Tar(format!(
            "tar header checksum mismatch: expected {expected}, computed {unsigned_sum}"
        )));
    }
    Ok(())
}

fn parse_octal(field: &[u8]) -> Result<u64, OciError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let text = std::str::from_utf8(&field[..end])
        .map_err(|_| OciError::Tar("non-UTF-8 octal header field".to_string()))?
        .trim_matches([' ', '\t', '\0']);
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text, 8).map_err(|_| OciError::Tar(format!("invalid octal field {text:?}")))
}

fn parse_size(field: &[u8]) -> Result<u64, OciError> {
    // Support GNU base-256 positive integer encoding when high bit is set.
    if !field.is_empty() && (field[0] & 0x80) != 0 {
        let mut val: u64 = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            val = val
                .checked_shl(8)
                .ok_or_else(|| OciError::Tar("base-256 tar size overflow".to_string()))?
                | u64::from(b);
        }
        return Ok(val);
    }
    parse_octal(field)
}

fn extract_header_str(field: &[u8], label: &str) -> Result<String, OciError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let slice = &field[..end];
    if slice.contains(&0) {
        return Err(OciError::Tar(format!("NUL byte in tar {label}")));
    }
    let s =
        std::str::from_utf8(slice).map_err(|_| OciError::Tar(format!("non-UTF-8 tar {label}")))?;
    Ok(s.to_string())
}

fn extract_ustar_path(header: &[u8; BLOCK_SIZE]) -> Result<String, OciError> {
    let name = extract_header_str(&header[0..100], "name")?;
    let is_ustar = &header[257..262] == b"ustar";
    let prefix = if is_ustar {
        extract_header_str(&header[345..500], "prefix")?
    } else {
        String::new()
    };
    if prefix.is_empty() {
        Ok(name)
    } else {
        Ok(format!("{prefix}/{name}"))
    }
}

fn read_bounded_meta_bytes<R: Read>(
    reader: &mut R,
    size: u64,
    label: &str,
) -> Result<Vec<u8>, OciError> {
    if size > MAX_EXTENDED_HEADER_BYTES {
        return Err(OciError::Tar(format!(
            "{label} exceeds {MAX_EXTENDED_HEADER_BYTES} bytes ({size})"
        )));
    }
    let mut buf = vec![0u8; size as usize];
    reader.read_exact(&mut buf)?;
    skip_padding(reader, size)?;
    Ok(buf)
}

fn read_bounded_meta_string<R: Read>(
    reader: &mut R,
    size: u64,
    label: &str,
) -> Result<String, OciError> {
    let mut raw = read_bounded_meta_bytes(reader, size, label)?;
    while raw.last() == Some(&0) {
        raw.pop();
    }
    if raw.contains(&0) {
        return Err(OciError::Tar(format!("embedded NUL byte in {label}")));
    }
    String::from_utf8(raw).map_err(|_| OciError::Tar(format!("non-UTF-8 {label}")))
}

fn parse_pax_records(raw: &[u8], out: &mut PaxOverrides) -> Result<(), OciError> {
    let mut pos = 0;
    while pos < raw.len() {
        let rest = &raw[pos..];
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            return Err(OciError::Tar("malformed PAX record length".to_string()));
        };
        let len_str = std::str::from_utf8(&rest[..sp])
            .map_err(|_| OciError::Tar("non-UTF-8 PAX length".to_string()))?;
        let rec_len: usize = len_str
            .parse()
            .map_err(|_| OciError::Tar(format!("invalid PAX record length {len_str:?}")))?;
        if rec_len <= sp + 1 || pos + rec_len > raw.len() {
            return Err(OciError::Tar("truncated or invalid PAX record".to_string()));
        }
        let body = &rest[sp + 1..rec_len];
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        if let Some(eq) = body.iter().position(|&b| b == b'=') {
            let key = std::str::from_utf8(&body[..eq])
                .map_err(|_| OciError::Tar("non-UTF-8 PAX key".to_string()))?;
            let val_bytes = &body[eq + 1..];
            match key {
                "path" => {
                    if val_bytes.contains(&0) {
                        return Err(OciError::Tar("NUL byte in PAX path".to_string()));
                    }
                    out.path = Some(
                        std::str::from_utf8(val_bytes)
                            .map_err(|_| OciError::Tar("non-UTF-8 PAX path".to_string()))?
                            .to_string(),
                    );
                }
                "linkpath" => {
                    if val_bytes.contains(&0) {
                        return Err(OciError::Tar("NUL byte in PAX linkpath".to_string()));
                    }
                    out.linkpath = Some(
                        std::str::from_utf8(val_bytes)
                            .map_err(|_| OciError::Tar("non-UTF-8 PAX linkpath".to_string()))?
                            .to_string(),
                    );
                }
                "size" => {
                    let s = std::str::from_utf8(val_bytes)
                        .map_err(|_| OciError::Tar("non-UTF-8 PAX size".to_string()))?;
                    out.size = Some(
                        s.parse::<u64>()
                            .map_err(|_| OciError::Tar(format!("invalid PAX size {s:?}")))?,
                    );
                }
                _ => {}
            }
        }
        pos += rec_len;
    }
    Ok(())
}

/// Validates and normalizes a tar member path into safe relative path components.
///
/// Returns `Ok(vec![])` ONLY for explicit root directory entries (`.` or `./`).
/// Rejects empty raw paths, absolute paths, `..` traversal, NUL bytes, and excessive depth.
pub fn validate_member_path(
    raw: &str,
    is_dir: bool,
    max_depth: usize,
) -> Result<Vec<String>, OciError> {
    if raw.is_empty() {
        return Err(OciError::Tar("empty tar member path".to_string()));
    }
    if raw.contains('\0') {
        return Err(OciError::Tar(format!(
            "NUL byte in tar member path {raw:?}"
        )));
    }
    if raw.starts_with('/') {
        return Err(OciError::Tar(format!(
            "refusing absolute tar member path {raw:?}"
        )));
    }

    let mut trimmed = raw;
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    if trimmed.starts_with('/') {
        return Err(OciError::Tar(format!(
            "refusing absolute tar member path {raw:?}"
        )));
    }

    if is_dir {
        trimmed = trimmed.trim_end_matches('/');
    } else if trimmed.ends_with('/') {
        return Err(OciError::Tar(format!(
            "non-directory tar entry {raw:?} has trailing slash"
        )));
    }

    if trimmed.is_empty() || trimmed == "." {
        if is_dir {
            return Ok(Vec::new());
        }
        return Err(OciError::Tar(format!(
            "refusing non-directory root path {raw:?}"
        )));
    }

    let mut components = Vec::new();
    for part in trimmed.split('/') {
        match part {
            "" => {
                return Err(OciError::Tar(format!(
                    "empty path component in tar member {raw:?}"
                )));
            }
            "." => continue,
            ".." => {
                return Err(OciError::Tar(format!(
                    "refusing parent traversal '..' in tar member {raw:?}"
                )));
            }
            normal => components.push(normal.to_string()),
        }
    }

    if components.len() > max_depth {
        return Err(OciError::Tar(format!(
            "tar member path {raw:?} exceeds max depth ({max_depth})"
        )));
    }
    Ok(components)
}

/// Validates that a symlink target is relative and never lexically escapes the unpack root.
pub fn validate_symlink_target(target: &str, parent_depth: usize) -> Result<(), OciError> {
    if target.is_empty() {
        return Err(OciError::Tar("empty symlink target".to_string()));
    }
    if target.contains('\0') {
        return Err(OciError::Tar(format!(
            "NUL byte in symlink target {target:?}"
        )));
    }
    if target.starts_with('/') {
        return Err(OciError::Tar(format!(
            "refusing absolute symlink target {target:?}"
        )));
    }
    let mut depth = parent_depth as isize;
    for comp in target.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(OciError::Tar(format!(
                        "refusing root-escaping symlink target {target:?}"
                    )));
                }
            }
            _ => {
                depth += 1;
            }
        }
    }
    Ok(())
}

/// Walks all symlinks in `dest_rootfs` and verifies that following chained relative symlinks
/// never escapes `dest_rootfs` and never loops beyond `MAX_SYMLINK_EXPANSIONS`.
fn verify_no_chained_symlink_escapes(dest_rootfs: &Path) -> Result<(), OciError> {
    let mut symlinks = Vec::new();
    let mut rel = Vec::new();
    collect_symlinks(dest_rootfs, dest_rootfs, &mut rel, &mut symlinks)?;

    for (link_rel, target) in symlinks {
        let parent_rel = &link_rel[..link_rel.len() - 1];
        verify_symlink_resolution(dest_rootfs, parent_rel, &link_rel, &target)?;
    }
    Ok(())
}

fn collect_symlinks(
    _root: &Path,
    dir: &Path,
    cur_rel: &mut Vec<String>,
    out: &mut Vec<(Vec<String>, String)>,
) -> Result<(), OciError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| OciError::Tar(format!("non-UTF-8 entry name under {}", dir.display())))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target_os = fs::read_link(&path)?;
            let target = target_os.into_os_string().into_string().map_err(|_| {
                OciError::Tar(format!("non-UTF-8 symlink target at {}", path.display()))
            })?;
            let mut full_rel = cur_rel.clone();
            full_rel.push(name);
            out.push((full_rel, target));
        } else if ft.is_dir() {
            cur_rel.push(name);
            collect_symlinks(_root, &path, cur_rel, out)?;
            cur_rel.pop();
        }
    }
    Ok(())
}

fn verify_symlink_resolution(
    dest_rootfs: &Path,
    parent_rel: &[String],
    link_rel: &[String],
    target: &str,
) -> Result<(), OciError> {
    let link_display = link_rel.join("/");
    if target.is_empty() || target.contains('\0') || target.starts_with('/') {
        return Err(OciError::Tar(format!(
            "refusing invalid/absolute symlink {link_display:?} -> {target:?}"
        )));
    }

    let mut cur: Vec<String> = parent_rel.to_vec();
    let mut queue: VecDeque<String> = target.split('/').map(ToString::to_string).collect();
    let mut expansions = 0usize;

    while let Some(comp) = queue.pop_front() {
        match comp.as_str() {
            "" | "." => continue,
            ".." => {
                if cur.pop().is_none() {
                    return Err(OciError::Tar(format!(
                        "refusing chained symlink escape from {link_display:?} -> {target:?}"
                    )));
                }
            }
            normal => {
                let mut probe = dest_rootfs.to_path_buf();
                for c in &cur {
                    probe.push(c);
                }
                probe.push(normal);

                match fs::symlink_metadata(&probe) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        expansions += 1;
                        if expansions > MAX_SYMLINK_EXPANSIONS {
                            return Err(OciError::Tar(format!(
                                "refusing symlink loop or excessive chain (> {MAX_SYMLINK_EXPANSIONS}) at {link_display:?}"
                            )));
                        }
                        let next_os = fs::read_link(&probe)?;
                        let next = next_os.into_os_string().into_string().map_err(|_| {
                            OciError::Tar(format!(
                                "non-UTF-8 symlink target at {}",
                                probe.display()
                            ))
                        })?;
                        if next.is_empty() || next.contains('\0') || next.starts_with('/') {
                            return Err(OciError::Tar(format!(
                                "refusing invalid/absolute chained symlink target {next:?} referenced from {link_display:?}"
                            )));
                        }
                        let parts: Vec<&str> = next.split('/').collect();
                        if queue.len() + parts.len() > MAX_SYMLINK_QUEUE {
                            return Err(OciError::Tar(format!(
                                "refusing symlink expansion bomb at {link_display:?}"
                            )));
                        }
                        for p in parts.into_iter().rev() {
                            queue.push_front(p.to_string());
                        }
                    }
                    Ok(_) => {
                        cur.push(normal.to_string());
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        cur.push(normal.to_string());
                    }
                    Err(e) => return Err(OciError::Io(e)),
                }
            }
        }
    }

    Ok(())
}

fn ensure_dest_root(dest_rootfs: &Path) -> Result<(), OciError> {
    match fs::symlink_metadata(dest_rootfs) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(OciError::Tar(format!(
                    "unpack root {} is not a real directory",
                    dest_rootfs.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(dest_rootfs)?;
            Ok(())
        }
        Err(e) => Err(OciError::Io(e)),
    }
}

fn ensure_parent_dirs(dest_rootfs: &Path, parents: &[String]) -> Result<PathBuf, OciError> {
    let mut cur = dest_rootfs.to_path_buf();
    for comp in parents {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    return Err(OciError::Tar(format!(
                        "refusing to traverse symlink parent {}",
                        cur.display()
                    )));
                }
                if !ft.is_dir() {
                    return Err(OciError::Tar(format!(
                        "parent path {} exists and is not a directory",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
            }
            Err(e) => return Err(OciError::Io(e)),
        }
    }
    Ok(cur)
}

fn create_safe_dir(path: &Path, mode: u32) -> Result<(), OciError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(OciError::Tar(format!(
                    "refusing to overwrite symlink {} with directory",
                    path.display()
                )));
            }
            if !ft.is_dir() {
                fs::remove_file(path)?;
                fs::create_dir(path)?;
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir(path)?;
        }
        Err(e) => return Err(OciError::Io(e)),
    }
    // Keep owner rwx so subsequent layers and host tools can unpack and clean up cleanly.
    let safe_mode = (mode & 0o0777) | 0o700;
    fs::set_permissions(path, fs::Permissions::from_mode(safe_mode))?;
    Ok(())
}

fn write_safe_regular_file<R: Read>(
    reader: &mut R,
    path: &Path,
    size: u64,
    mode: u32,
) -> Result<(), OciError> {
    remove_entry_if_exists(path)?;
    let safe_mode = mode & 0o0777;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(safe_mode | 0o600)
        .custom_flags(O_NOFOLLOW)
        .open(path)?;

    let mut remaining = size;
    let mut buf = [0u8; 8192];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        match reader.read(&mut buf[..want]) {
            Ok(0) => {
                return Err(OciError::Tar(format!(
                    "unexpected EOF reading payload for {}",
                    path.display()
                )));
            }
            Ok(n) => {
                file.write_all(&buf[..n])?;
                remaining -= n as u64;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(OciError::Io(e)),
        }
    }
    file.flush()?;
    drop(file);

    fs::set_permissions(path, fs::Permissions::from_mode(safe_mode))?;
    skip_padding(reader, size)?;
    Ok(())
}

fn resolve_existing_regular_file(
    dest_rootfs: &Path,
    components: &[String],
) -> Result<PathBuf, OciError> {
    let mut cur = dest_rootfs.to_path_buf();
    for comp in &components[..components.len() - 1] {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            OciError::Tar(format!(
                "hardlink target parent {} unavailable: {e}",
                cur.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(OciError::Tar(format!(
                "refusing hardlink target through non-directory/symlink {}",
                cur.display()
            )));
        }
    }
    cur.push(components.last().expect("non-empty components"));
    let meta = fs::symlink_metadata(&cur)
        .map_err(|e| OciError::Tar(format!("hardlink target {} missing: {e}", cur.display())))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(OciError::Tar(format!(
            "refusing hardlink to non-regular file {}",
            cur.display()
        )));
    }
    Ok(cur)
}

fn remove_entry_if_exists(path: &Path) -> Result<(), OciError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                make_tree_writable_for_removal(path)?;
                fs::remove_dir_all(path)?;
            } else {
                fs::remove_file(path)?;
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(OciError::Io(e)),
    }
}

fn make_tree_writable_for_removal(dir: &Path) -> Result<(), OciError> {
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if fs::symlink_metadata(&p)?.file_type().is_dir() {
            make_tree_writable_for_removal(&p)?;
        }
    }
    Ok(())
}

fn clear_directory_contents(dir: &Path) -> Result<(), OciError> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(OciError::Tar(format!(
            "cannot apply opaque whiteout to non-directory {}",
            dir.display()
        )));
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        remove_entry_if_exists(&entry.path())?;
    }
    Ok(())
}

fn skip_padding<R: Read>(reader: &mut R, size: u64) -> Result<(), OciError> {
    let rem = (size % BLOCK_SIZE as u64) as usize;
    if rem == 0 {
        return Ok(());
    }
    let pad = BLOCK_SIZE - rem;
    let mut discard = [0u8; BLOCK_SIZE];
    reader.read_exact(&mut discard[..pad])?;
    Ok(())
}

fn skip_padded_payload<R: Read>(reader: &mut R, size: u64) -> Result<(), OciError> {
    let mut remaining = size;
    let mut buf = [0u8; 4096];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        match reader.read(&mut buf[..want]) {
            Ok(0) => {
                return Err(OciError::Tar(
                    "unexpected EOF skipping tar payload".to_string(),
                ));
            }
            Ok(n) => remaining -= n as u64,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(OciError::Io(e)),
        }
    }
    skip_padding(reader, size)
}

// --- Pure-Rust ustar Archive Writer (for tests & offline KVM verification) ---

#[cfg(any(test, feature = "test-hooks"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TarEntryKind {
    File(Vec<u8>),
    Dir,
    Symlink(String),
    Hardlink(String),
    Fifo,
    CharDev,
    BlockDev,
}

#[cfg(any(test, feature = "test-hooks"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarEntry {
    pub path: String,
    pub mode: u32,
    pub kind: TarEntryKind,
}

#[cfg(any(test, feature = "test-hooks"))]
impl TarEntry {
    pub fn file(path: impl Into<String>, mode: u32, data: impl Into<Vec<u8>>) -> Self {
        Self {
            path: path.into(),
            mode,
            kind: TarEntryKind::File(data.into()),
        }
    }

    pub fn dir(path: impl Into<String>, mode: u32) -> Self {
        Self {
            path: path.into(),
            mode,
            kind: TarEntryKind::Dir,
        }
    }

    pub fn symlink(path: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            mode: 0o777,
            kind: TarEntryKind::Symlink(target.into()),
        }
    }

    pub fn hardlink(path: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            mode: 0o644,
            kind: TarEntryKind::Hardlink(target.into()),
        }
    }

    pub fn fifo(path: impl Into<String>, mode: u32) -> Self {
        Self {
            path: path.into(),
            mode,
            kind: TarEntryKind::Fifo,
        }
    }
}

/// Builds a valid POSIX `ustar` archive in memory without shelling out to GNU `tar`.
///
/// Intentionally permits writing adversarial paths, modes, and device/FIFO typeflags so
/// red-team tests can construct malicious OCI layers directly in Rust.
#[cfg(any(test, feature = "test-hooks"))]
pub fn write_ustar_archive(entries: &[TarEntry]) -> Result<Vec<u8>, OciError> {
    let mut out = Vec::new();
    for entry in entries {
        let (typeflag, payload, linkname): (u8, &[u8], &str) = match &entry.kind {
            TarEntryKind::File(bytes) => (b'0', bytes.as_slice(), ""),
            TarEntryKind::Dir => (b'5', &[], ""),
            TarEntryKind::Symlink(target) => (b'2', &[], target.as_str()),
            TarEntryKind::Hardlink(target) => (b'1', &[], target.as_str()),
            TarEntryKind::Fifo => (b'6', &[], ""),
            TarEntryKind::CharDev => (b'3', &[], ""),
            TarEntryKind::BlockDev => (b'4', &[], ""),
        };

        if linkname.len() > 100 {
            let mut data = linkname.as_bytes().to_vec();
            data.push(0);
            write_raw_header(
                &mut out,
                "././@LongLink",
                0o644,
                data.len() as u64,
                b'K',
                "",
            )?;
            write_padded_bytes(&mut out, &data);
        }

        let (name_field, prefix_field) = split_ustar_name(&entry.path);
        if name_field.len() > 100 || prefix_field.len() > 155 {
            let mut data = entry.path.as_bytes().to_vec();
            data.push(0);
            write_raw_header(
                &mut out,
                "././@LongLink",
                0o644,
                data.len() as u64,
                b'L',
                "",
            )?;
            write_padded_bytes(&mut out, &data);
            let truncated = &entry.path[..entry.path.len().min(100)];
            let truncated_link = &linkname[..linkname.len().min(100)];
            write_raw_header(
                &mut out,
                truncated,
                entry.mode,
                payload.len() as u64,
                typeflag,
                truncated_link,
            )?;
        } else {
            let truncated_link = &linkname[..linkname.len().min(100)];
            write_ustar_header_with_prefix(
                &mut out,
                name_field,
                prefix_field,
                entry.mode,
                payload.len() as u64,
                typeflag,
                truncated_link,
            )?;
        }

        if !payload.is_empty() {
            write_padded_bytes(&mut out, payload);
        }
    }

    // Two 512-byte zero blocks terminate a POSIX tar archive.
    out.extend_from_slice(&[0u8; BLOCK_SIZE * 2]);
    Ok(out)
}

#[cfg(any(test, feature = "test-hooks"))]
fn split_ustar_name(path: &str) -> (&str, &str) {
    if path.len() <= 100 {
        return (path, "");
    }
    // Find a '/' split point where prefix <= 155 and name <= 100.
    for (idx, ch) in path.char_indices() {
        if ch == '/' && idx <= 155 && (path.len() - idx - 1) <= 100 {
            return (&path[idx + 1..], &path[..idx]);
        }
    }
    (path, "")
}

#[cfg(any(test, feature = "test-hooks"))]
fn write_raw_header(
    out: &mut Vec<u8>,
    name: &str,
    mode: u32,
    size: u64,
    typeflag: u8,
    linkname: &str,
) -> Result<(), OciError> {
    write_ustar_header_with_prefix(out, name, "", mode, size, typeflag, linkname)
}

#[cfg(any(test, feature = "test-hooks"))]
fn write_ustar_header_with_prefix(
    out: &mut Vec<u8>,
    name: &str,
    prefix: &str,
    mode: u32,
    size: u64,
    typeflag: u8,
    linkname: &str,
) -> Result<(), OciError> {
    let mut header = [0u8; BLOCK_SIZE];
    copy_field(&mut header[0..100], name.as_bytes())?;
    write_octal(&mut header[100..108], u64::from(mode))?;
    write_octal(&mut header[108..116], 0)?; // uid
    write_octal(&mut header[116..124], 0)?; // gid
    write_octal(&mut header[124..136], size)?;
    write_octal(&mut header[136..148], 0)?; // mtime
    header[148..156].fill(b' ');
    header[156] = typeflag;
    copy_field(&mut header[157..257], linkname.as_bytes())?;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    copy_field(&mut header[345..500], prefix.as_bytes())?;

    let sum: u64 = header.iter().map(|&b| u64::from(b)).sum();
    let chk = format!("{sum:06o}\0 ");
    header[148..156].copy_from_slice(chk.as_bytes());

    out.extend_from_slice(&header);
    Ok(())
}

#[cfg(any(test, feature = "test-hooks"))]
fn copy_field(dst: &mut [u8], src: &[u8]) -> Result<(), OciError> {
    if src.len() > dst.len() {
        return Err(OciError::Tar(format!(
            "tar field length {} exceeds {}",
            src.len(),
            dst.len()
        )));
    }
    dst[..src.len()].copy_from_slice(src);
    Ok(())
}

#[cfg(any(test, feature = "test-hooks"))]
fn write_octal(dst: &mut [u8], value: u64) -> Result<(), OciError> {
    let width = dst.len() - 1;
    let formatted = format!("{value:0width$o}");
    if formatted.len() > width {
        return Err(OciError::Tar(format!(
            "octal value {value} overflows {width}-byte field"
        )));
    }
    dst[..width].copy_from_slice(formatted.as_bytes());
    dst[width] = 0;
    Ok(())
}

#[cfg(any(test, feature = "test-hooks"))]
fn write_padded_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
    let rem = bytes.len() % BLOCK_SIZE;
    if rem != 0 {
        let pad = BLOCK_SIZE - rem;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
}
