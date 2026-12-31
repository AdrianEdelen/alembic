//! Ephemeral microVM runner abstraction and host capability runtime struct.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use alembic_egress_proxy::{DnsResolver, EgressPolicy};
use alembic_secret_broker::SecretVault;
use alembic_vmm::{
    BoxConfig, DEFAULT_BOX_CPUS, DEFAULT_BOX_MEMORY_MIB, EgressVsockBridge, EphemeralResult,
    ResourceLimits, RunDirGuard, StateMount, create_private_run_dir, run_ephemeral_streaming,
};

use crate::{AlembicError, Result, RuntimeAssets};

/// Parameters for executing an ephemeral workspace microVM with declared capabilities.
pub struct RunCapsRequest<'a> {
    pub run_dir: Option<&'a Path>,
    pub state_dir: &'a Path,
    pub secrets_dir: Option<&'a Path>,
    pub egress_vsock: Option<&'a EgressVsockBridge>,
    pub command: &'a [String],
    pub timeout: Duration,
}

/// Narrow execution hook so unit tests can verify Gatekeeper-before-launch invariants without KVM.
pub trait EphemeralRunner {
    fn run(
        &self,
        state_dir: &Path,
        command: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult>;

    fn run_with_caps(
        &self,
        state_dir: &Path,
        secrets_dir: Option<&Path>,
        egress_vsock: Option<&EgressVsockBridge>,
        command: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult> {
        if secrets_dir.is_none() && egress_vsock.is_none() {
            self.run(state_dir, command, timeout)
        } else {
            Err(AlembicError::Invalid(
                "runner does not support secrets or egress capabilities".into(),
            ))
        }
    }

    /// Optional hook to pre-allocate a per-run directory so the supervisor can bind
    /// `<run_dir>/vsock.sock_<port>` before `boot_box` runs.
    fn prepare_run_dir(&self) -> Result<Option<PathBuf>> {
        Ok(None)
    }

    /// Execute with capabilities inside a pre-allocated `run_dir` from `prepare_run_dir`.
    fn run_with_caps_in_dir(
        &self,
        run_dir: Option<&Path>,
        state_dir: &Path,
        secrets_dir: Option<&Path>,
        egress_vsock: Option<&EgressVsockBridge>,
        command: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult> {
        let _ = run_dir;
        self.run_with_caps(state_dir, secrets_dir, egress_vsock, command, timeout)
    }

    /// Variant that notifies `on_vmm_pid` once the child microVM PID is known.
    fn run_with_caps_in_dir_pid_hook(
        &self,
        req: &RunCapsRequest<'_>,
        _on_vmm_pid: &dyn Fn(u32),
    ) -> Result<EphemeralResult> {
        self.run_with_caps_in_dir(
            req.run_dir,
            req.state_dir,
            req.secrets_dir,
            req.egress_vsock,
            req.command,
            req.timeout,
        )
    }
}

/// Real Cloud Hypervisor + virtiofsd runner (zero virtual NICs) with per-run unique runtime dirs.
pub struct VmmEphemeralRunner {
    pub assets: RuntimeAssets,
    pub runtime_dir: PathBuf,
    pub read_only_state: bool,
}

impl VmmEphemeralRunner {
    /// Allocates a unique `0o700` per-run directory under `self.runtime_dir`.
    pub fn allocate_run_dir(&self) -> Result<PathBuf> {
        let guard = create_private_run_dir(&self.runtime_dir, "run")?;
        let path = guard.path().to_path_buf();
        std::mem::forget(guard);
        Ok(path)
    }

    fn run_in_dir(
        &self,
        run_dir: &Path,
        req: &RunCapsRequest<'_>,
        on_vmm_pid: &dyn Fn(u32),
    ) -> Result<EphemeralResult> {
        let mut limits = ResourceLimits::default_for_box(DEFAULT_BOX_MEMORY_MIB);
        limits.strict = std::env::var("ALEMBIC_CGROUP_STRICT").as_deref() == Ok("1");
        let cfg = BoxConfig {
            kernel: self.assets.kernel.clone(),
            initramfs: self.assets.initramfs.clone(),
            rootfs_dir: self.assets.workspace_rootfs.clone(),
            state: Some(StateMount {
                host_dir: req.state_dir.to_path_buf(),
                read_only: self.read_only_state,
            }),
            secrets_dir: req.secrets_dir.map(Path::to_path_buf),
            vsock: None,
            egress_vsock: req.egress_vsock.cloned(),
            planner_vsock: None,
            pty_vsock: None,
            memory_mib: DEFAULT_BOX_MEMORY_MIB,
            cpus: DEFAULT_BOX_CPUS,
            limits: Some(limits),
            runtime_dir: run_dir.to_path_buf(),
            command_override: req.command.to_vec(),
            cloud_hypervisor_bin: self.assets.cloud_hypervisor_bin.clone(),
            virtiofsd_bin: self.assets.virtiofsd_bin.clone(),
        };
        Ok(run_ephemeral_streaming(
            &cfg,
            req.timeout,
            on_vmm_pid,
            |_| {},
        )?)
    }
}

impl EphemeralRunner for VmmEphemeralRunner {
    fn run(
        &self,
        state_dir: &Path,
        command: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult> {
        self.run_with_caps(state_dir, None, None, command, timeout)
    }

    fn run_with_caps(
        &self,
        state_dir: &Path,
        secrets_dir: Option<&Path>,
        egress_vsock: Option<&EgressVsockBridge>,
        command: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult> {
        self.run_with_caps_in_dir(None, state_dir, secrets_dir, egress_vsock, command, timeout)
    }

    fn prepare_run_dir(&self) -> Result<Option<PathBuf>> {
        Ok(Some(self.allocate_run_dir()?))
    }

    fn run_with_caps_in_dir(
        &self,
        run_dir: Option<&Path>,
        state_dir: &Path,
        secrets_dir: Option<&Path>,
        egress_vsock: Option<&EgressVsockBridge>,
        command: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult> {
        self.run_with_caps_in_dir_pid_hook(
            &RunCapsRequest {
                run_dir,
                state_dir,
                secrets_dir,
                egress_vsock,
                command,
                timeout,
            },
            &|_| {},
        )
    }

    fn run_with_caps_in_dir_pid_hook(
        &self,
        req: &RunCapsRequest<'_>,
        on_vmm_pid: &dyn Fn(u32),
    ) -> Result<EphemeralResult> {
        match req.run_dir {
            Some(dir) => self.run_in_dir(dir, req, on_vmm_pid),
            None => {
                let owned = self.allocate_run_dir()?;
                let _guard = RunDirGuard(owned.clone());
                self.run_in_dir(&owned, req, on_vmm_pid)
            }
        }
    }
}

/// Host-side capability providers bound 1:1 to Gatekeeper-approved workspace declarations.
#[derive(Default)]
pub struct WorkspaceRuntime<'a> {
    /// Encrypted vault and verified RAM-backed root mount (e.g. `/dev/shm`).
    pub secret_vault: Option<(&'a SecretVault, PathBuf)>,
    /// L7 egress allowlist policies keyed by `policy_id`.
    pub egress_policies: BTreeMap<String, EgressPolicy>,
    /// Optional DNS resolver override for per-run `ProxyServer` (defaults to system DNS).
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    /// Optional additional trusted CA bundle (PEM) for deterministic offline TLS tests.
    pub extra_ca_pem: Option<Vec<u8>>,
    /// Test-only escape hatch allowing private/loopback upstream IPs in `ProxyServer`.
    #[cfg(any(test, feature = "test-hooks"))]
    pub allow_private_ips_for_test: bool,
    /// Out-of-band trusted Ed25519 public keys authorized to sign `OverrideGrant`s.
    pub trusted_override_pubkeys: Vec<[u8; 32]>,
}

impl fmt::Debug for WorkspaceRuntime<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut dbg = f.debug_struct("WorkspaceRuntime");
        dbg.field(
            "secret_vault",
            &self.secret_vault.as_ref().map(|(_, p)| p.as_path()),
        )
        .field(
            "egress_policies",
            &self.egress_policies.keys().collect::<Vec<_>>(),
        )
        .field(
            "dns_resolver",
            &self.dns_resolver.as_ref().map(|_| "<custom>"),
        )
        .field("extra_ca_pem_set", &self.extra_ca_pem.is_some());
        #[cfg(any(test, feature = "test-hooks"))]
        dbg.field(
            "allow_private_ips_for_test",
            &self.allow_private_ips_for_test,
        );
        dbg.field(
            "trusted_override_pubkeys_count",
            &self.trusted_override_pubkeys.len(),
        )
        .finish()
    }
}
