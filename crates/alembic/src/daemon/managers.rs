//! Server-side secret vault and OCI Fetcher Box image managers for `alembicd`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use alembic_control_api::{
    BackendError, ImageManager, PulledImageInfo, RemovedImageInfo, SecretManager, SecretSummary,
};
use alembic_egress_proxy::{AllowedTarget, DnsResolver};
use alembic_gatekeeper::{Integrity, Sensitivity, VolumeMode as GateVolumeMode};
use alembic_oci_fetcher::{FetcherBoxHost, OciCacheStore, VmmFetcherRunner};
use alembic_secret_broker::SecretVault;
use alembic_vmm::{DEFAULT_BOX_CPUS, DEFAULT_FETCHER_MEMORY_MIB};
use state_btrfs::{BtrfsDriver, CoWDriver, DirCopyDriver, StateManager, VolumeMode};

use crate::RuntimeAssets;
use crate::daemon::config::DriverKind;

pub const DEFAULT_OCI_CACHE_VOLUME: &str = "oci-cache";

/// Server-side secret vault manager sharing `Arc<Mutex<SecretVault>>` with `VmmWorkspaceExecutor`.
pub struct DaemonSecretManager {
    vault: Arc<Mutex<SecretVault>>,
}

impl DaemonSecretManager {
    pub fn new(vault: Arc<Mutex<SecretVault>>) -> Self {
        Self { vault }
    }
}

impl SecretManager for DaemonSecretManager {
    fn list(&self) -> Result<Vec<SecretSummary>, BackendError> {
        let guard = self
            .vault
            .lock()
            .map_err(|_| BackendError::Internal("secret vault lock poisoned".to_string()))?;
        Ok(guard
            .list()
            .into_iter()
            .map(|(id, consumer_id)| SecretSummary {
                id: id.to_string(),
                consumer_id: consumer_id.to_string(),
            })
            .collect())
    }

    fn set(
        &self,
        id: &str,
        consumer_id: &str,
        value: &[u8],
    ) -> Result<SecretSummary, BackendError> {
        let mut guard = self
            .vault
            .lock()
            .map_err(|_| BackendError::Internal("secret vault lock poisoned".to_string()))?;
        guard
            .seal(id, consumer_id, value)
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(SecretSummary {
            id: id.to_string(),
            consumer_id: consumer_id.to_string(),
        })
    }

    fn remove(&self, id: &str) -> Result<bool, BackendError> {
        let mut guard = self
            .vault
            .lock()
            .map_err(|_| BackendError::Internal("secret vault lock poisoned".to_string()))?;
        guard
            .remove(id)
            .map_err(|e| BackendError::Internal(e.to_string()))
    }
}

/// Server-side OCI Fetcher Box image manager backed by `OciCacheStore`.
pub struct DaemonImageManager {
    pub state_root: PathBuf,
    pub runtime_dir: PathBuf,
    pub driver_kind: DriverKind,
    pub assets: RuntimeAssets,
    pub cache: OciCacheStore,
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    pub extra_egress_targets: Vec<AllowedTarget>,
    pub extra_ca_pem: Option<Vec<u8>>,
    pub branch_quota_bytes: Option<u64>,
    pub cgroup_strict: bool,
    pub shutdown: Option<&'static AtomicBool>,
    #[cfg(feature = "test-hooks")]
    pub allow_private_ips_for_test: bool,
}

impl DaemonImageManager {
    pub fn new(
        state_root: PathBuf,
        runtime_dir: PathBuf,
        driver_kind: DriverKind,
        assets: RuntimeAssets,
        cache: OciCacheStore,
    ) -> Self {
        Self {
            state_root,
            runtime_dir,
            driver_kind,
            assets,
            cache,
            dns_resolver: None,
            extra_egress_targets: Vec::new(),
            extra_ca_pem: None,
            branch_quota_bytes: None,
            cgroup_strict: false,
            shutdown: None,
            #[cfg(feature = "test-hooks")]
            allow_private_ips_for_test: false,
        }
    }

    fn pull_with_driver<D: CoWDriver>(
        &self,
        driver: D,
        alias: &str,
        image_ref: &str,
    ) -> Result<PulledImageInfo, BackendError> {
        let mut state = StateManager::open(&self.state_root, driver)
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        state.set_branch_quota(self.branch_quota_bytes);
        let status = state
            .status()
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        if !status
            .volumes
            .iter()
            .any(|v| v.name == DEFAULT_OCI_CACHE_VOLUME)
        {
            state
                .init_volume_with_policy(
                    DEFAULT_OCI_CACHE_VOLUME,
                    VolumeMode::Branchable,
                    Sensitivity::Public,
                    Integrity::Untrusted,
                )
                .map_err(|e| BackendError::Internal(e.to_string()))?;
        }
        let policy = state
            .policy()
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let Some(pvol) = policy
            .volumes
            .iter()
            .find(|v| v.id == DEFAULT_OCI_CACHE_VOLUME)
        else {
            return Err(BackendError::PolicyDenied(format!(
                "OCI cache volume '{DEFAULT_OCI_CACHE_VOLUME}' missing from HostPolicy"
            )));
        };
        if pvol.mode != GateVolumeMode::Branchable
            || pvol.sensitivity != Sensitivity::Public
            || pvol.integrity != Integrity::Untrusted
        {
            return Err(BackendError::PolicyDenied(format!(
                "OCI cache volume '{DEFAULT_OCI_CACHE_VOLUME}' must be branchable/public/untrusted (fail closed)"
            )));
        }

        let host = FetcherBoxHost {
            dns_resolver: self.dns_resolver.clone(),
            #[cfg(feature = "test-hooks")]
            allow_private_ips_for_test: self.allow_private_ips_for_test,
            extra_egress_targets: self.extra_egress_targets.clone(),
            extra_ca_pem: self.extra_ca_pem.clone(),
            ..FetcherBoxHost::default()
        };
        let runner = VmmFetcherRunner {
            kernel: self.assets.kernel.clone(),
            initramfs: self.assets.initramfs.clone(),
            fetcher_rootfs: self.assets.oci_fetcher_rootfs.clone(),
            runtime_dir: self.runtime_dir.clone(),
            cloud_hypervisor_bin: self.assets.cloud_hypervisor_bin.clone(),
            virtiofsd_bin: self.assets.virtiofsd_bin.clone(),
            memory_mib: DEFAULT_FETCHER_MEMORY_MIB,
            cpus: DEFAULT_BOX_CPUS,
            cgroup_strict: self.cgroup_strict,
            shutdown: self.shutdown,
        };
        let outcome = host
            .pull_cached_oci_via_microvm(
                &mut state,
                &runner,
                &alembic_oci_fetcher::PullCachedOciReq {
                    host_policy: &policy,
                    cache: &self.cache,
                    alias,
                    image_ref,
                    cache_volume: DEFAULT_OCI_CACHE_VOLUME,
                    policy_id: "oci-registry",
                },
            )
            .map_err(|e| match e {
                alembic_oci_fetcher::OciError::PolicyDenied(_)
                | alembic_oci_fetcher::OciError::HostileEntries(_) => {
                    BackendError::PolicyDenied(e.to_string())
                }
                _ => BackendError::Internal(e.to_string()),
            })?;
        Ok(PulledImageInfo {
            alias: outcome.image.alias,
            image_ref: outcome.image.image_ref,
            manifest_sha256: outcome.image.manifest_sha256,
            rootfs_path: outcome.image.rootfs_dir.display().to_string(),
            snapshot_id: outcome.image.snapshot_id,
            layer_digests: outcome.image.layer_digests,
            cached_layers_reused: outcome.cached_layers_reused,
        })
    }
}

impl ImageManager for DaemonImageManager {
    fn pull(&self, alias: &str, image_ref: &str) -> Result<PulledImageInfo, BackendError> {
        match self.driver_kind {
            DriverKind::Btrfs => self.pull_with_driver(BtrfsDriver, alias, image_ref),
            DriverKind::Dir => self.pull_with_driver(DirCopyDriver, alias, image_ref),
        }
    }

    fn list(&self) -> Result<Vec<PulledImageInfo>, BackendError> {
        let images = self
            .cache
            .list_images()
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(images
            .into_iter()
            .map(|img| PulledImageInfo {
                alias: img.alias,
                image_ref: img.image_ref,
                manifest_sha256: img.manifest_sha256,
                rootfs_path: img.rootfs_dir.display().to_string(),
                snapshot_id: img.snapshot_id,
                layer_digests: img.layer_digests,
                cached_layers_reused: 0,
            })
            .collect())
    }

    fn remove(&self, alias: &str) -> Result<RemovedImageInfo, BackendError> {
        let out = match self.driver_kind {
            DriverKind::Btrfs => {
                let mut state = StateManager::open(&self.state_root, BtrfsDriver)
                    .map_err(|e| BackendError::Internal(e.to_string()))?;
                self.cache.remove_image_and_gc(&mut state, alias)
            }
            DriverKind::Dir => {
                let mut state = StateManager::open(&self.state_root, DirCopyDriver)
                    .map_err(|e| BackendError::Internal(e.to_string()))?;
                self.cache.remove_image_and_gc(&mut state, alias)
            }
        }
        .map_err(|e| match e {
            alembic_oci_fetcher::OciError::InvalidConfig(_) => BackendError::Invalid(e.to_string()),
            _ => BackendError::Internal(e.to_string()),
        })?;
        Ok(RemovedImageInfo {
            alias: out.alias,
            removed: out.removed,
            pruned_snapshots: out.pruned_snapshots,
        })
    }
}
