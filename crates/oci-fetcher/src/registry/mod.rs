//! Minimal HTTP/1.1 OCI Distribution v2 client and rootfs preparer for `alembic-guest-shim`.

mod http;
mod types;

pub use types::{
    FetchOptions, FetchResult, ImageRef, OciContainerConfig, OciDescriptor, OciImageConfig,
    OciImageMeta, OciManifest,
};

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use alembic_gatekeeper::persist::{O_NOFOLLOW, encode_hex};
use flate2::read::GzDecoder;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::tar::{TarLimits, UnpackStats, unpack_oci_tar_with_limits};
use crate::{OciError, sha256_bytes};
use http::{HttpTransport, MAX_META_BODY_BYTES, STREAM_IO_BUF_BYTES};
use types::OciIndex;

const ACCEPT_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json";
const MAX_ENV_VARS: usize = 128;
const MAX_ENV_ENTRY_BYTES: usize = 4096;
const BLOCKED_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_LIBRARY_PATH",
    "GLIBC_TUNABLES",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "PROMPT_COMMAND",
    "GCONV_PATH",
    "IFS",
    "BASH_ENV",
    "ENV",
];
const PROXY_ENV_KEYS: &[&str] = &["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"];

const GUEST_MOUNTPOINTS: &[&str] = &[
    "proc",
    "sys",
    "dev",
    "tmp",
    "var/lib/app",
    "run/alembic/secrets",
    "etc/alembic",
];

const DEFAULT_PASSWD: &str = "nobody:x:65534:65534:nobody:/tmp:/bin/sh\n";
const DEFAULT_HOSTS: &str = "127.0.0.1 localhost\n";

/// Fetches an OCI image over HTTP/1.1 (via `HTTP_PROXY` or direct HTTP), verifies SHA-256 digests
/// on config and every layer BEFORE unpacking, unpacks layers safely into `<out_dir>/rootfs`,
/// prepares `alembic-guest-shim` mountpoints + `etc/alembic/argv`, and writes `<out_dir>/oci-meta.json`.
pub fn fetch_oci_image(
    image_ref_str: &str,
    out_dir: &Path,
    options: &FetchOptions,
) -> Result<FetchResult, OciError> {
    let image_ref = ImageRef::parse(image_ref_str)?;
    let transport = HttpTransport::from_options(&image_ref, options)?;

    // 1. Fetch and parse OCI image manifest (resolving multi-arch index/manifest-list if returned).
    let manifest_path = format!("/v2/{}/manifests/{}", image_ref.repo, image_ref.reference);
    let raw_manifest_bytes =
        transport.get(&manifest_path, Some(ACCEPT_MANIFEST), MAX_META_BODY_BYTES)?;
    let raw_manifest_sha256 = sha256_bytes(&raw_manifest_bytes);
    if let Some(expected_digest) = image_ref.reference.strip_prefix("sha256:")
        && raw_manifest_sha256 != expected_digest
    {
        return Err(OciError::DigestMismatch {
            artifact: format!("manifest {}", image_ref.raw),
            expected: format!("sha256:{expected_digest}"),
            actual: format!("sha256:{raw_manifest_sha256}"),
        });
    }
    let (manifest_bytes, manifest_sha256) = resolve_single_manifest(
        &transport,
        &image_ref.repo,
        raw_manifest_bytes,
        raw_manifest_sha256,
    )?;
    let manifest: OciManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.layers.is_empty() {
        return Err(OciError::InvalidConfig(
            "OCI manifest contains zero layers".to_string(),
        ));
    }

    // 2. Fetch and verify OCI image config blob BEFORE using it.
    let config_digest = validate_digest_format(&manifest.config.digest)?;
    let config_path = format!("/v2/{}/blobs/{config_digest}", image_ref.repo);
    let config_bytes = transport.get(&config_path, None, MAX_META_BODY_BYTES)?;
    verify_sha256_digest("config blob", config_digest, &config_bytes)?;
    let image_config: OciImageConfig = serde_json::from_slice(&config_bytes)?;

    let container_cfg = image_config.config.unwrap_or_default();
    let argv = resolve_oci_argv(&container_cfg, options.argv_override.as_deref())?;
    let env = sanitize_oci_env(container_cfg.env.unwrap_or_default())?;
    let working_dir = container_cfg.working_dir.filter(|w| !w.trim().is_empty());
    if let Some(wd) = working_dir.as_deref() {
        validate_oci_working_dir(wd)?;
    }

    let all_layer_digests: Vec<String> = manifest
        .layers
        .iter()
        .map(|l| validate_digest_format(&l.digest).map(str::to_string))
        .collect::<Result<Vec<_>, _>>()?;

    fs::create_dir_all(out_dir)?;
    let rootfs_dir = out_dir.join("rootfs");

    if options.resolve_only {
        let meta = OciImageMeta {
            image_ref: image_ref.raw,
            manifest_sha256,
            config_digest: config_digest.to_string(),
            layer_digests: all_layer_digests,
            argv,
            env,
            working_dir,
        };
        let meta_path = out_dir.join("resolved-manifest.json");
        let mut meta_json = serde_json::to_vec_pretty(&meta)?;
        meta_json.push(b'\n');
        write_regular_file_no_follow(&meta_path, &meta_json, 0o644)?;
        return Ok(FetchResult {
            rootfs_dir,
            meta_path,
            meta,
            stats: UnpackStats::default(),
        });
    }

    let total_layers = manifest.layers.len();
    let layer_start = options.layer_start;
    let layer_end = options.layer_end.unwrap_or(total_layers).min(total_layers);
    if layer_start > layer_end || layer_start >= total_layers {
        return Err(OciError::InvalidConfig(format!(
            "invalid layer range {layer_start}..{layer_end} for {total_layers} layers"
        )));
    }

    // 3. Prepare `<out_dir>/rootfs` directory (wipe stale files only when starting at layer 0).
    if layer_start == 0 {
        match fs::symlink_metadata(&rootfs_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(OciError::Tar(format!(
                        "output rootfs path {} is not a real directory",
                        rootfs_dir.display()
                    )));
                }
                fs::remove_dir_all(&rootfs_dir)?;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(OciError::Io(e)),
        }
        fs::create_dir(&rootfs_dir)?;
    } else {
        let meta = fs::symlink_metadata(&rootfs_dir).map_err(|e| {
            OciError::InvalidConfig(format!(
                "layer_start={layer_start} requires existing rootfs dir {}: {e}",
                rootfs_dir.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(OciError::Tar(format!(
                "existing rootfs path {} is not a real directory",
                rootfs_dir.display()
            )));
        }
    }

    // 4. Stream each layer directly to a staging `.blob` file, verify SHA-256 on the fly,
    //    then stream-unpack from disk (constant guest RAM; `.blob` always removed on exit).
    let mut cumulative_stats = UnpackStats::default();
    for (idx, layer) in manifest.layers[layer_start..layer_end].iter().enumerate() {
        let abs_idx = layer_start + idx;
        let digest = validate_digest_format(&layer.digest)?;
        let blob_path = format!("/v2/{}/blobs/{digest}", image_ref.repo);
        let staging_path = out_dir.join(format!(".layer-{abs_idx}.blob"));
        let (blob_file, _blob_guard) = create_staging_blob_file(&staging_path)?;

        let mut sink = HashingFileSink::new(blob_file);
        transport.get_to_writer(&blob_path, None, options.limits.max_bytes, &mut sink)?;
        let (mut blob_file, actual_hex, magic) = sink.finish()?;
        let expected_hex = &digest["sha256:".len()..];
        if actual_hex != expected_hex {
            return Err(OciError::DigestMismatch {
                artifact: format!("layer[{abs_idx}]"),
                expected: digest.to_string(),
                actual: format!("sha256:{actual_hex}"),
            });
        }

        let remaining_files = options
            .limits
            .max_files
            .saturating_sub(cumulative_stats.total_entries());
        let remaining_bytes = options
            .limits
            .max_bytes
            .saturating_sub(cumulative_stats.bytes);
        let layer_limits = TarLimits {
            max_files: remaining_files,
            max_bytes: remaining_bytes,
            max_depth: options.limits.max_depth,
        };

        let is_gzip = layer.media_type.ends_with("+gzip")
            || layer.media_type.ends_with(".gzip")
            || magic == [0x1f, 0x8b];

        blob_file.seek(SeekFrom::Start(0))?;
        let reader = BufReader::with_capacity(STREAM_IO_BUF_BYTES, blob_file);
        let layer_stats = if is_gzip {
            unpack_gzip_tar_reader(reader, &rootfs_dir, layer_limits)?
        } else {
            unpack_oci_tar_with_limits(reader, &rootfs_dir, layer_limits)?
        };
        cumulative_stats.merge(&layer_stats);
        // `_blob_guard` drops here, deleting `.layer-{abs_idx}.blob` before the next layer.
    }

    // 5. Prepare unpacked rootfs for `alembic-guest-shim` on the final layer.
    let meta = OciImageMeta {
        image_ref: image_ref.raw,
        manifest_sha256,
        config_digest: config_digest.to_string(),
        layer_digests: all_layer_digests,
        argv,
        env,
        working_dir,
    };
    if layer_end >= total_layers {
        prepare_guest_shim_rootfs(&rootfs_dir, &meta)?;
    }

    // 6. Write `<out_dir>/oci-meta.json`.
    let meta_path = out_dir.join("oci-meta.json");
    let mut meta_json = serde_json::to_vec_pretty(&meta)?;
    meta_json.push(b'\n');
    write_regular_file_no_follow(&meta_path, &meta_json, 0o644)?;

    Ok(FetchResult {
        rootfs_dir,
        meta_path,
        meta,
        stats: cumulative_stats,
    })
}

fn validate_digest_format(digest: &str) -> Result<&str, OciError> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(OciError::DigestMismatch {
            artifact: "digest".to_string(),
            expected: "sha256:<64-hex>".to_string(),
            actual: digest.to_string(),
        });
    };
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(OciError::DigestMismatch {
            artifact: "digest".to_string(),
            expected: "sha256:<64 lowercase hex>".to_string(),
            actual: digest.to_string(),
        });
    }
    Ok(digest)
}

pub fn verify_sha256_digest(
    artifact: &str,
    expected_digest: &str,
    bytes: &[u8],
) -> Result<(), OciError> {
    let expected = validate_digest_format(expected_digest)?;
    let expected_hex = &expected["sha256:".len()..];
    let actual_hex = sha256_bytes(bytes);
    if actual_hex != expected_hex {
        return Err(OciError::DigestMismatch {
            artifact: artifact.to_string(),
            expected: expected.to_string(),
            actual: format!("sha256:{actual_hex}"),
        });
    }
    Ok(())
}

fn resolve_oci_argv(
    cfg: &OciContainerConfig,
    override_argv: Option<&[String]>,
) -> Result<Vec<String>, OciError> {
    let mut argv = Vec::new();
    if let Some(ep) = &cfg.entrypoint {
        argv.extend(ep.iter().cloned());
    }
    if let Some(cmd) = &cfg.cmd {
        argv.extend(cmd.iter().cloned());
    }
    if argv.is_empty() {
        if let Some(custom) = override_argv
            && !custom.is_empty()
        {
            argv = custom.to_vec();
        } else {
            return Err(OciError::InvalidConfig(
                "OCI image config defines neither Entrypoint nor Cmd (and no argv override supplied)"
                    .to_string(),
            ));
        }
    }
    for arg in &argv {
        if arg.is_empty() || arg.contains(['\n', '\r', '\0']) {
            return Err(OciError::InvalidConfig(format!(
                "invalid OCI argv element {arg:?} (empty or contains newline/NUL)"
            )));
        }
    }
    Ok(argv)
}

fn target_oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn resolve_single_manifest(
    transport: &HttpTransport,
    repo: &str,
    raw_bytes: Vec<u8>,
    raw_sha256: String,
) -> Result<(Vec<u8>, String), OciError> {
    let val: serde_json::Value = serde_json::from_slice(&raw_bytes)?;
    if val.get("manifests").is_none() {
        return Ok((raw_bytes, raw_sha256));
    }
    let index: OciIndex = serde_json::from_value(val)?;
    let want_arch = target_oci_arch();
    let entry = index
        .manifests
        .iter()
        .find(|m| {
            m.platform
                .as_ref()
                .is_some_and(|p| p.os == "linux" && p.architecture == want_arch)
        })
        .ok_or_else(|| {
            OciError::InvalidConfig(format!("OCI image index has no linux/{want_arch} manifest"))
        })?;
    let digest = validate_digest_format(&entry.digest)?;
    let path = format!("/v2/{repo}/manifests/{digest}");
    let child_bytes = transport.get(&path, Some(ACCEPT_MANIFEST), MAX_META_BODY_BYTES)?;
    verify_sha256_digest("selected platform manifest", digest, &child_bytes)?;
    let child_sha256 = sha256_bytes(&child_bytes);
    Ok((child_bytes, child_sha256))
}

fn is_valid_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validate_path_env(path_val: &str) -> Result<(), OciError> {
    if path_val.is_empty() {
        return Err(OciError::InvalidConfig(
            "OCI PATH must not be empty".to_string(),
        ));
    }
    for seg in path_val.split(':') {
        if seg.is_empty() || !seg.starts_with('/') {
            return Err(OciError::InvalidConfig(format!(
                "OCI PATH entry {seg:?} must be absolute"
            )));
        }
        if Path::new(seg)
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        {
            return Err(OciError::InvalidConfig(format!(
                "OCI PATH entry {seg:?} must not contain '.' or '..'"
            )));
        }
    }
    Ok(())
}

fn sanitize_oci_env(entries: Vec<String>) -> Result<Vec<String>, OciError> {
    if entries.len() > MAX_ENV_VARS {
        return Err(OciError::InvalidConfig(format!(
            "OCI env exceeds {MAX_ENV_VARS} entries"
        )));
    }
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.len() > MAX_ENV_ENTRY_BYTES {
            return Err(OciError::InvalidConfig(
                "OCI env entry exceeds size limit".to_string(),
            ));
        }
        if entry.contains(['\0', '\r', '\n']) {
            return Err(OciError::InvalidConfig(format!(
                "OCI env entry contains control characters: {entry:?}"
            )));
        }
        let Some((key, val)) = entry.split_once('=') else {
            return Err(OciError::InvalidConfig(format!(
                "OCI env entry missing '=': {entry:?}"
            )));
        };
        if !is_valid_env_key(key) {
            return Err(OciError::InvalidConfig(format!(
                "invalid OCI env key {key:?}"
            )));
        }
        if BLOCKED_ENV_KEYS.contains(&key) {
            return Err(OciError::InvalidConfig(format!(
                "blocked dangerous OCI env key {key:?}"
            )));
        }
        if PROXY_ENV_KEYS.contains(&key) || key == "ALEMBIC_PLANNER_SOCK" {
            continue;
        }
        if key == "PATH" {
            validate_path_env(val)?;
        }
        out.push(entry);
    }
    Ok(out)
}

fn validate_oci_working_dir(wd: &str) -> Result<(), OciError> {
    if wd.is_empty()
        || !wd.starts_with('/')
        || wd.bytes().any(|b| b == 0 || b.is_ascii_control())
        || Path::new(wd)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(OciError::InvalidConfig(format!(
            "invalid OCI WorkingDir {wd:?}"
        )));
    }
    Ok(())
}

#[derive(Serialize)]
struct GuestShimOciMeta<'a> {
    argv: &'a [String],
    env: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    working_dir: Option<&'a str>,
}

fn prepare_guest_shim_rootfs(rootfs_dir: &Path, meta: &OciImageMeta) -> Result<(), OciError> {
    for rel in GUEST_MOUNTPOINTS {
        ensure_safe_dir_chain(rootfs_dir, rel)?;
    }

    let mut argv_content = String::new();
    for arg in &meta.argv {
        argv_content.push_str(arg);
        argv_content.push('\n');
    }
    let etc_alembic = ensure_safe_dir_chain(rootfs_dir, "etc/alembic")?;
    write_regular_file_no_follow(&etc_alembic.join("argv"), argv_content.as_bytes(), 0o644)?;

    let shim_meta = GuestShimOciMeta {
        argv: &meta.argv,
        env: &meta.env,
        working_dir: meta.working_dir.as_deref(),
    };
    let mut shim_json = serde_json::to_vec_pretty(&shim_meta)?;
    shim_json.push(b'\n');
    write_regular_file_no_follow(&etc_alembic.join("oci-meta.json"), &shim_json, 0o644)?;

    let etc_dir = ensure_safe_dir_chain(rootfs_dir, "etc")?;
    let passwd_path = etc_dir.join("passwd");
    if matches!(fs::symlink_metadata(&passwd_path), Err(e) if e.kind() == ErrorKind::NotFound) {
        write_regular_file_no_follow(&passwd_path, DEFAULT_PASSWD.as_bytes(), 0o644)?;
    }

    let hosts_path = etc_dir.join("hosts");
    if matches!(fs::symlink_metadata(&hosts_path), Err(e) if e.kind() == ErrorKind::NotFound) {
        write_regular_file_no_follow(&hosts_path, DEFAULT_HOSTS.as_bytes(), 0o644)?;
    }
    Ok(())
}

fn ensure_safe_dir_chain(root: &Path, rel: &str) -> Result<PathBuf, OciError> {
    let mut cur = root.to_path_buf();
    for comp in rel.split('/').filter(|c| !c.is_empty()) {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(OciError::Tar(format!(
                        "refusing to prepare guest mountpoint through non-directory/symlink {}",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
                fs::set_permissions(&cur, fs::Permissions::from_mode(0o755))?;
            }
            Err(e) => return Err(OciError::Io(e)),
        }
    }
    Ok(cur)
}

fn write_regular_file_no_follow(path: &Path, bytes: &[u8], mode: u32) -> Result<(), OciError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || meta.file_type().is_dir() {
                return Err(OciError::Tar(format!(
                    "refusing to overwrite symlink or directory at {}",
                    path.display()
                )));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(OciError::Io(e)),
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(O_NOFOLLOW)
        .open(path)?;
    f.write_all(bytes)?;
    f.flush()?;
    Ok(())
}

struct BlobFileGuard(PathBuf);

impl Drop for BlobFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn create_staging_blob_file(path: &Path) -> Result<(File, BlobFileGuard), OciError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(OciError::Tar(format!(
                    "refusing to reuse non-regular staging blob path {}",
                    path.display()
                )));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(OciError::Io(e)),
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(path)?;
    Ok((file, BlobFileGuard(path.to_path_buf())))
}

struct HashingFileSink {
    file: File,
    hasher: Sha256,
    bytes_written: u64,
    magic: [u8; 2],
    magic_len: usize,
}

impl HashingFileSink {
    fn new(file: File) -> Self {
        Self {
            file,
            hasher: Sha256::new(),
            bytes_written: 0,
            magic: [0u8; 2],
            magic_len: 0,
        }
    }

    fn finish(mut self) -> Result<(File, String, [u8; 2]), OciError> {
        self.file.flush()?;
        let hex = encode_hex(&self.hasher.finalize());
        Ok((self.file, hex, self.magic))
    }
}

impl Write for HashingFileSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write_all(buf)?;
        self.hasher.update(buf);
        self.bytes_written += buf.len() as u64;
        if self.magic_len < 2 {
            let take = (2 - self.magic_len).min(buf.len());
            self.magic[self.magic_len..self.magic_len + take].copy_from_slice(&buf[..take]);
            self.magic_len += take;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn unpack_gzip_tar_reader<R: Read>(
    reader: R,
    rootfs_dir: &Path,
    limits: TarLimits,
) -> Result<UnpackStats, OciError> {
    // Bound total decompressed bytes (including tar/PAX metadata headers) before entry parsing.
    let decompressed_cap = limits.max_bytes.saturating_mul(2).max(64 * 1024 * 1024);
    let decoder = GzDecoder::new(reader).take(decompressed_cap);
    unpack_oci_tar_with_limits(decoder, rootfs_dir, limits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_oci_env_matches_guest_shim_rules() {
        for key in BLOCKED_ENV_KEYS {
            assert!(
                sanitize_oci_env(vec![format!("{key}=evil")]).is_err(),
                "expected blocked key {key} to fail"
            );
        }
        assert!(sanitize_oci_env(vec!["PATH=relative:/bin".into()]).is_err());
        assert!(sanitize_oci_env(vec!["PATH=.:/bin".into()]).is_err());
        assert!(sanitize_oci_env(vec!["PATH=/usr/../bin".into()]).is_err());
        assert!(sanitize_oci_env(vec!["PATH=".into()]).is_err());
        assert!(sanitize_oci_env(vec!["A=1".into(); MAX_ENV_VARS + 1]).is_err());
        assert!(sanitize_oci_env(vec![format!("A={}", "x".repeat(MAX_ENV_ENTRY_BYTES))]).is_err());
        let ok = sanitize_oci_env(vec![
            "PATH=/usr/local/bin:/usr/bin:/bin".into(),
            "HTTP_PROXY=http://evil.test".into(),
            "APP_ENV=prod".into(),
        ])
        .unwrap();
        assert_eq!(
            ok,
            vec!["PATH=/usr/local/bin:/usr/bin:/bin", "APP_ENV=prod"]
        );
        assert!(
            serde_json::from_str::<OciImageMeta>(
                r#"{
            "image_ref":"r","manifest_sha256":"m","config_digest":"c",
            "layer_digests":[],"argv":["sh"],"bogus":true
        }"#
            )
            .is_err()
        );
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    fn serve_blob_test_registry(
        manifest_json: Vec<u8>,
        config_json: Vec<u8>,
        config_digest: String,
        layer_bytes: Vec<u8>,
        layer_digest: String,
        chunked: bool,
    ) -> (u16, std::thread::JoinHandle<()>) {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 4096];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (body, use_chunked) = if path.contains("/manifests/") {
                    (manifest_json.as_slice(), false)
                } else if path.ends_with(&config_digest) {
                    (config_json.as_slice(), false)
                } else if path.ends_with(&layer_digest) {
                    (layer_bytes.as_slice(), chunked)
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                };
                if use_chunked {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    );
                    for part in body.chunks(32 * 1024) {
                        let _ = write!(stream, "{:x}\r\n", part.len());
                        let _ = stream.write_all(part);
                        let _ = stream.write_all(b"\r\n");
                    }
                    let _ = stream.write_all(b"0\r\n\r\n");
                } else {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(body);
                }
                let _ = stream.flush();
            }
        });
        (port, handle)
    }

    #[test]
    fn streams_large_gzip_layer_content_length_and_chunked_and_cleans_blob() {
        use crate::tar::{TarEntry, TarEntryKind, write_ustar_archive};

        let payload = vec![b'Z'; 16 * 1024 * 1024];
        let tar_bytes = write_ustar_archive(&[TarEntry {
            path: "opt/big.bin".into(),
            kind: TarEntryKind::File(payload),
            mode: 0o644,
        }])
        .unwrap();
        let gz = gzip_bytes(&tar_bytes);
        let layer_digest = format!("sha256:{}", sha256_bytes(&gz));
        let config_json = br#"{"config":{"Cmd":["/bin/sh"]}}"#.to_vec();
        let config_digest = format!("sha256:{}", sha256_bytes(&config_json));
        let manifest_json = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_json.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer_digest,
                "size": gz.len()
            }]
        }))
        .unwrap();

        for (label, chunked) in [("cl", false), ("chunked", true)] {
            let (port, handle) = serve_blob_test_registry(
                manifest_json.clone(),
                config_json.clone(),
                config_digest.clone(),
                gz.clone(),
                layer_digest.clone(),
                chunked,
            );
            let out = std::env::temp_dir()
                .join(format!("alembic-oci-stream-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&out);
            let img_ref = format!("http://127.0.0.1:{port}/repo/large:v1");
            let mut opts = FetchOptions::direct();
            opts.limits.max_bytes = 32 * 1024 * 1024;
            let res = fetch_oci_image(&img_ref, &out, &opts).unwrap();
            assert_eq!(
                fs::metadata(res.rootfs_dir.join("opt/big.bin"))
                    .unwrap()
                    .len(),
                16 * 1024 * 1024
            );
            assert!(!out.join(".layer-0.blob").exists());
            handle.join().unwrap();
            let _ = fs::remove_dir_all(&out);
        }
    }

    #[test]
    fn tampered_digest_and_oversized_layer_abort_and_remove_blob() {
        use crate::tar::{TarEntry, TarEntryKind, write_ustar_archive};

        let tar_bytes = write_ustar_archive(&[TarEntry {
            path: "opt/evil.txt".into(),
            kind: TarEntryKind::File(vec![b'x'; 2048]),
            mode: 0o644,
        }])
        .unwrap();
        let gz = gzip_bytes(&tar_bytes);
        let real_digest = format!("sha256:{}", sha256_bytes(&gz));
        let fake_digest = format!("sha256:{}", "0".repeat(64));
        let config_json = br#"{"config":{"Cmd":["/bin/sh"]}}"#.to_vec();
        let config_digest = format!("sha256:{}", sha256_bytes(&config_json));

        let bad_manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_json.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": fake_digest,
                "size": gz.len()
            }]
        }))
        .unwrap();
        let (port1, h1) = serve_blob_test_registry(
            bad_manifest,
            config_json.clone(),
            config_digest.clone(),
            gz.clone(),
            fake_digest,
            false,
        );
        let out1 =
            std::env::temp_dir().join(format!("alembic-oci-bad-digest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out1);
        let err = fetch_oci_image(
            &format!("http://127.0.0.1:{port1}/repo/bad:v1"),
            &out1,
            &FetchOptions::direct(),
        )
        .unwrap_err();
        assert!(
            matches!(err, OciError::DigestMismatch { .. }),
            "got {err:?}"
        );
        assert!(!out1.join("rootfs/opt/evil.txt").exists());
        assert!(!out1.join(".layer-0.blob").exists());
        h1.join().unwrap();
        let _ = fs::remove_dir_all(&out1);

        let big_manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_json.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": real_digest,
                "size": gz.len()
            }]
        }))
        .unwrap();
        let (port2, h2) = serve_blob_test_registry(
            big_manifest,
            config_json,
            config_digest,
            gz,
            real_digest,
            true,
        );
        let out2 =
            std::env::temp_dir().join(format!("alembic-oci-oversized-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out2);
        let mut opts = FetchOptions::direct();
        opts.limits.max_bytes = 64;
        let err2 = fetch_oci_image(
            &format!("http://127.0.0.1:{port2}/repo/big:v1"),
            &out2,
            &opts,
        )
        .unwrap_err();
        assert!(matches!(err2, OciError::Http { .. }), "got {err2:?}");
        assert!(!out2.join(".layer-0.blob").exists());
        h2.join().unwrap();
        let _ = fs::remove_dir_all(&out2);
    }
}
