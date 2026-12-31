//! Host/guest runtime asset configuration and FHS/env path resolution.

#![forbid(unsafe_code)]

use std::path::PathBuf;

/// Optional declarative overrides for host/guest runtime assets in `alembicd.json`.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeAssetsConfig {
    #[serde(default)]
    pub kernel: Option<PathBuf>,
    #[serde(default)]
    pub initramfs: Option<PathBuf>,
    #[serde(default)]
    pub workspace_rootfs: Option<PathBuf>,
    #[serde(default)]
    pub oci_fetcher_rootfs: Option<PathBuf>,
    #[serde(default)]
    pub cloud_hypervisor_bin: Option<PathBuf>,
    #[serde(default)]
    pub virtiofsd_bin: Option<PathBuf>,
}

/// Minimal runtime artifact paths supplied via config, env vars, or standard system locations.
#[derive(Debug, Clone)]
pub struct RuntimeAssets {
    pub kernel: PathBuf,
    pub initramfs: Option<PathBuf>,
    pub notes_svc_rootfs: PathBuf,
    pub workspace_rootfs: PathBuf,
    pub sqlite_rootfs: PathBuf,
    pub oci_fetcher_rootfs: PathBuf,
    pub cloud_hypervisor_bin: PathBuf,
    pub virtiofsd_bin: PathBuf,
}

fn first_existing(candidates: &[&str]) -> Option<PathBuf> {
    candidates.iter().map(PathBuf::from).find(|p| p.exists())
}

fn find_in_path_or_dirs(bin_name: &str, extra_paths: &[&str]) -> PathBuf {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    if let Some(found) = first_existing(extra_paths) {
        return found;
    }
    PathBuf::from(bin_name)
}

impl RuntimeAssets {
    /// Resolve runtime asset paths with precedence:
    /// `cfg` field -> `ALEMBIC_*` env var -> standard FHS / `/opt/alembic` fallback.
    pub fn resolve(cfg: Option<&RuntimeAssetsConfig>) -> Self {
        let pick_path = |cfg_val: Option<&PathBuf>, env_key: &str, candidates: &[&str]| {
            if let Some(p) = cfg_val {
                return p.clone();
            }
            if let Some(v) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
                return PathBuf::from(v);
            }
            first_existing(candidates).unwrap_or_else(|| PathBuf::from(candidates[0]))
        };
        let pick_bin = |cfg_val: Option<&PathBuf>, env_key: &str, bin: &str, extras: &[&str]| {
            if let Some(p) = cfg_val {
                return p.clone();
            }
            if let Some(v) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
                return PathBuf::from(v);
            }
            find_in_path_or_dirs(bin, extras)
        };
        let initramfs = cfg
            .and_then(|c| c.initramfs.clone())
            .or_else(|| {
                std::env::var_os("ALEMBIC_INITRAMFS")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| {
                first_existing(&[
                    "/usr/share/alembic/guest-initramfs.cpio.gz",
                    "/usr/local/share/alembic/guest-initramfs.cpio.gz",
                    "/opt/alembic/guest-initramfs.cpio.gz",
                ])
            });

        Self {
            kernel: pick_path(
                cfg.and_then(|c| c.kernel.as_ref()),
                "ALEMBIC_KERNEL",
                &[
                    "/usr/share/alembic/bzImage",
                    "/usr/local/share/alembic/bzImage",
                    "/opt/alembic/bzImage",
                ],
            ),
            initramfs,
            notes_svc_rootfs: pick_path(
                None,
                "ALEMBIC_FFI_NOTES_SVC",
                &[
                    "/usr/share/alembic/ffi-notes-svc",
                    "/opt/alembic/ffi-notes-svc",
                ],
            ),
            workspace_rootfs: pick_path(
                cfg.and_then(|c| c.workspace_rootfs.as_ref()),
                "ALEMBIC_FFI_WORKSPACE",
                &[
                    "/usr/share/alembic/ffi-workspace-busybox",
                    "/usr/local/share/alembic/ffi-workspace-busybox",
                    "/opt/alembic/ffi-workspace-busybox",
                ],
            ),
            sqlite_rootfs: pick_path(
                None,
                "ALEMBIC_FFI_SQLITE",
                &["/usr/share/alembic/ffi-sqlite", "/opt/alembic/ffi-sqlite"],
            ),
            oci_fetcher_rootfs: pick_path(
                cfg.and_then(|c| c.oci_fetcher_rootfs.as_ref()),
                "ALEMBIC_FFI_OCI_FETCHER",
                &[
                    "/usr/share/alembic/ffi-oci-fetcher",
                    "/usr/local/share/alembic/ffi-oci-fetcher",
                    "/opt/alembic/ffi-oci-fetcher",
                ],
            ),
            cloud_hypervisor_bin: pick_bin(
                cfg.and_then(|c| c.cloud_hypervisor_bin.as_ref()),
                "ALEMBIC_CLOUD_HYPERVISOR",
                "cloud-hypervisor",
                &[
                    "/usr/bin/cloud-hypervisor",
                    "/usr/local/bin/cloud-hypervisor",
                ],
            ),
            virtiofsd_bin: pick_bin(
                cfg.and_then(|c| c.virtiofsd_bin.as_ref()),
                "ALEMBIC_VIRTIOFSD",
                "virtiofsd",
                &[
                    "/usr/libexec/virtiofsd",
                    "/usr/lib/virtiofsd",
                    "/usr/bin/virtiofsd",
                ],
            ),
        }
    }

    pub fn from_env() -> Self {
        Self::resolve(None)
    }
}
