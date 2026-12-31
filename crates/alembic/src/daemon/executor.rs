//! Server-side KVM microVM and interactive Planner Box executors for `alembicd`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use alembic_control_api::{
    AgentIoEvent, AgentSessionExecutor, AgentSessionOutcome, AgentSessionRequest, BackendError,
    SpawnPlannerListenerFn, WorkspaceExecOutcome, WorkspaceExecRequest, WorkspaceExecutor,
};
use alembic_egress_proxy::{
    AllowedTarget, DnsResolver, EgressPolicy, EgressProxyHandle, ProxyConfig, ProxyServer,
    ResolvedAuthHeader, SystemDnsResolver, build_tls_client_config, normalize_domain_host,
    validate_injected_header_name, validate_injected_header_value,
};
use alembic_gatekeeper::{EgressClass, Integrity, validate_id};
use alembic_oci_fetcher::OciCacheStore;
use alembic_secret_broker::{
    InjectedSecretDir, RAM_DIR_PREFIX, SecretVault, is_ram_backed_mount, sweep_stale_ram_dirs,
};
use alembic_vmm::{
    BoxConfig, DEFAULT_AGENT_MEMORY_MIB, DEFAULT_BOX_CPUS, DEFAULT_BOX_MEMORY_MIB,
    DEFAULT_BOX_PIDS_MAX, DEFAULT_EGRESS_GUEST_LOCAL_PORT, DEFAULT_EGRESS_VSOCK_PORT,
    DEFAULT_PLANNER_VSOCK_PORT, DEFAULT_PTY_VSOCK_PORT, EgressVsockBridge, HostVsockBridge,
    PtySanitizer, ResourceLimits, StateMount, boot_box, create_private_run_dir, next_vsock_cid,
    run_ephemeral_with_cancel_fn, stop_box,
};

use crate::RuntimeAssets;

/// Server-side KVM microVM executor wired with per-run `AF_VSOCK` L7 egress proxy and RAM secrets.
pub struct VmmWorkspaceExecutor {
    pub assets: RuntimeAssets,
    pub runtime_dir: PathBuf,
    pub egress_policies: BTreeMap<String, EgressPolicy>,
    pub allowed_rootfs: BTreeMap<String, PathBuf>,
    pub oci_cache: Option<OciCacheStore>,
    pub secret_vault: Option<(Arc<Mutex<SecretVault>>, PathBuf)>,
    pub extra_ca_pem: Option<Vec<u8>>,
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    pub cgroup_strict: bool,
    pub box_memory_mib: u32,
    pub agent_memory_mib: u32,
    pub box_cpus: u32,
    pub box_pids_max: u32,
    pub egress_io_timeout: Option<Duration>,
    pub shutdown: Option<&'static AtomicBool>,
    #[cfg(any(test, feature = "test-hooks"))]
    pub allow_private_ips_for_test: bool,
}

impl VmmWorkspaceExecutor {
    pub fn new(assets: RuntimeAssets, runtime_dir: PathBuf) -> Self {
        Self {
            assets,
            runtime_dir,
            egress_policies: BTreeMap::new(),
            allowed_rootfs: BTreeMap::new(),
            oci_cache: None,
            secret_vault: None,
            extra_ca_pem: None,
            dns_resolver: None,
            cgroup_strict: false,
            box_memory_mib: DEFAULT_BOX_MEMORY_MIB,
            agent_memory_mib: DEFAULT_AGENT_MEMORY_MIB,
            box_cpus: DEFAULT_BOX_CPUS,
            box_pids_max: DEFAULT_BOX_PIDS_MAX,
            egress_io_timeout: None,
            shutdown: None,
            #[cfg(any(test, feature = "test-hooks"))]
            allow_private_ips_for_test: false,
        }
    }

    fn is_shutdown(&self) -> bool {
        self.shutdown
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
    }

    fn build_limits(&self, memory_mib: u32) -> ResourceLimits {
        let mut limits = ResourceLimits::default_for_box(memory_mib);
        limits.pids_max = Some(self.box_pids_max);
        limits.strict =
            self.cgroup_strict || std::env::var("ALEMBIC_CGROUP_STRICT").as_deref() == Ok("1");
        limits
    }

    pub fn resolve_rootfs(&self, requested: Option<&str>) -> Result<PathBuf, BackendError> {
        let Some(alias) = requested else {
            return Ok(self.assets.workspace_rootfs.clone());
        };
        if let Err(detail) = validate_id(alias) {
            return Err(BackendError::PolicyDenied(format!(
                "requested rootfs {alias:?} must be a registered alias, not a host path: {detail}"
            )));
        }
        if let Some(registered) = self.allowed_rootfs.get(alias) {
            return Ok(registered.clone());
        }
        if let Some(cache) = &self.oci_cache
            && let Ok(Some(img)) = cache.get_image(alias)
        {
            return Ok(img.rootfs_dir);
        }
        Err(BackendError::PolicyDenied(format!(
            "requested rootfs alias {alias:?} is not in daemon allowed_rootfs registry or pulled OCI cache (fail closed)"
        )))
    }

    fn resolve_egress_policy(
        &self,
        req: &WorkspaceExecRequest,
    ) -> Result<Option<EgressPolicy>, BackendError> {
        match &req.workspace.egress {
            EgressClass::None => Ok(None),
            EgressClass::Unrestricted => Err(BackendError::PolicyDenied(
                "unrestricted egress is not wired in alembicd runtime (fail closed)".to_string(),
            )),
            EgressClass::Restricted { policy_id } => {
                if self.egress_policies.contains_key(policy_id) && !req.egress_allow.is_empty() {
                    return Err(BackendError::PolicyDenied(format!(
                        "cannot override configured egress policy '{policy_id}' with inline egress_allow (fail closed)"
                    )));
                }
                let policy = if !req.egress_allow.is_empty() {
                    if req.workspace.integrity == Integrity::Trusted {
                        return Err(BackendError::PolicyDenied(
                            "inline egress_allow is forbidden for Trusted workspaces (declare a policy in alembicd.json)"
                                .to_string(),
                        ));
                    }
                    let mut allowed_targets = Vec::with_capacity(req.egress_allow.len());
                    for t in &req.egress_allow {
                        let host = normalize_domain_host(&t.host).ok_or_else(|| {
                            BackendError::PolicyDenied(format!(
                                "invalid or raw-IP egress_allow host {:?} (fail closed)",
                                t.host
                            ))
                        })?;
                        if t.port == 0 {
                            return Err(BackendError::PolicyDenied(
                                "egress_allow port must be > 0 (fail closed)".to_string(),
                            ));
                        }
                        allowed_targets.push(AllowedTarget {
                            host,
                            port: t.port,
                            allow_connect: t.allow_connect,
                            force_tls: false,
                            auth_header: None,
                        });
                    }
                    EgressPolicy {
                        policy_id: policy_id.clone(),
                        allowed_targets,
                    }
                } else if let Some(pol) = self.egress_policies.get(policy_id) {
                    pol.clone()
                } else {
                    return Err(BackendError::PolicyDenied(format!(
                        "restricted egress policy '{policy_id}' has no allowlisted targets in alembicd (fail closed)"
                    )));
                };
                if policy.allowed_targets.is_empty() {
                    return Err(BackendError::PolicyDenied(format!(
                        "restricted egress policy '{policy_id}' has empty allowlist (fail closed)"
                    )));
                }
                Ok(Some(policy))
            }
        }
    }

    fn spawn_egress_proxy_for_policy(
        &self,
        pol: EgressPolicy,
        cid: u32,
        run_dir: &Path,
    ) -> Result<(EgressProxyHandle, EgressVsockBridge), BackendError> {
        #[cfg(any(test, feature = "test-hooks"))]
        let mut proxy_cfg = {
            let mut cfg = ProxyConfig::new(pol);
            cfg.allow_private_ips_for_test = self.allow_private_ips_for_test;
            cfg
        };
        #[cfg(not(any(test, feature = "test-hooks")))]
        let mut proxy_cfg = ProxyConfig::new(pol);
        proxy_cfg.extra_ca_pem = self.extra_ca_pem.clone();
        if let Some(timeout) = self.egress_io_timeout {
            proxy_cfg.io_timeout = proxy_cfg.io_timeout.min(timeout);
            proxy_cfg.idle_read_timeout = timeout;
        }
        let consumer_id = format!("egress-{}", proxy_cfg.policy.policy_id);
        for target in &proxy_cfg.policy.allowed_targets {
            let Some(ref auth) = target.auth_header else {
                continue;
            };
            let Some((vault, _)) = &self.secret_vault else {
                return Err(BackendError::PolicyDenied(format!(
                    "egress policy '{}' declares auth_header secret '{}' but alembicd has no secret_vault configured (fail closed)",
                    proxy_cfg.policy.policy_id, auth.secret_id
                )));
            };
            let secret_bytes = {
                let guard = vault.lock().map_err(|_| {
                    BackendError::Internal("secret vault lock poisoned".to_string())
                })?;
                guard
                    .unseal_for_consumer(
                        &auth.secret_id,
                        &consumer_id,
                        std::slice::from_ref(&auth.secret_id),
                    )
                    .map_err(|e| {
                        BackendError::PolicyDenied(format!(
                            "failed unsealing egress auth_header secret '{}': {e}",
                            auth.secret_id
                        ))
                    })?
            };
            let secret_str = std::str::from_utf8(&secret_bytes).map_err(|_| {
                BackendError::PolicyDenied(format!(
                    "egress auth_header secret '{}' is not valid UTF-8",
                    auth.secret_id
                ))
            })?;
            let resolved_hdr = ResolvedAuthHeader::from_prefix_and_secret(
                auth.header_name.clone(),
                &auth.value_prefix,
                secret_str,
            );
            validate_injected_header_name(&resolved_hdr.header_name)
                .map_err(BackendError::PolicyDenied)?;
            validate_injected_header_value(&resolved_hdr.header_value)
                .map_err(BackendError::PolicyDenied)?;
            let norm_host = normalize_domain_host(&target.host).ok_or_else(|| {
                BackendError::PolicyDenied(format!(
                    "invalid egress auth_header target host {:?}",
                    target.host
                ))
            })?;
            proxy_cfg
                .injected_headers
                .insert((norm_host, target.port), resolved_hdr);
        }

        let proxy = Arc::new(match &self.dns_resolver {
            Some(resolver) => {
                ProxyServer::try_new(proxy_cfg, Arc::clone(resolver)).map_err(|e| {
                    BackendError::Internal(format!("invalid egress proxy TLS config: {e}"))
                })?
            }
            None => ProxyServer::try_new(proxy_cfg, Arc::new(SystemDnsResolver)).map_err(|e| {
                BackendError::Internal(format!("invalid egress proxy TLS config: {e}"))
            })?,
        });

        let egress_sock = run_dir.join(format!("vsock.sock_{DEFAULT_EGRESS_VSOCK_PORT}"));
        let _ = fs::remove_file(&egress_sock);
        let listener = UnixListener::bind(&egress_sock).map_err(|e| {
            BackendError::Internal(format!("bind egress socket {}: {e}", egress_sock.display()))
        })?;
        fs::set_permissions(&egress_sock, Permissions::from_mode(0o600)).map_err(|e| {
            BackendError::Internal(format!(
                "chmod egress socket {}: {e}",
                egress_sock.display()
            ))
        })?;
        let handle = EgressProxyHandle::spawn(listener, proxy);
        let bridge = EgressVsockBridge {
            cid,
            host_vsock_port: DEFAULT_EGRESS_VSOCK_PORT,
            guest_local_port: DEFAULT_EGRESS_GUEST_LOCAL_PORT,
        };
        Ok((handle, bridge))
    }

    fn bind_private_vsock_listener(path: &Path, label: &str) -> Result<UnixListener, BackendError> {
        let _ = fs::remove_file(path);
        let listener = UnixListener::bind(path).map_err(|e| {
            BackendError::Internal(format!("bind {label} socket {}: {e}", path.display()))
        })?;
        fs::set_permissions(path, Permissions::from_mode(0o600)).map_err(|e| {
            BackendError::Internal(format!("chmod {label} socket {}: {e}", path.display()))
        })?;
        Ok(listener)
    }

    fn execute_inner(
        &self,
        req: &WorkspaceExecRequest,
        on_vmm_pid: &dyn Fn(u32),
        on_chunk: &dyn Fn(&str),
    ) -> Result<WorkspaceExecOutcome, BackendError> {
        let rootfs_dir = self.resolve_rootfs(req.rootfs.as_deref())?;
        let egress_pol = self.resolve_egress_policy(req)?;
        if req.planner_unbound
            && egress_pol
                .as_ref()
                .is_some_and(|p| p.allowed_targets.iter().any(|t| t.auth_header.is_some()))
        {
            return Err(BackendError::PolicyDenied(
                "unbound planner cannot invoke auth_header-injected egress policies (fail closed)"
                    .to_string(),
            ));
        }
        if egress_pol.is_some()
            && let Some(ca_pem) = self.extra_ca_pem.as_deref()
        {
            build_tls_client_config(Some(ca_pem)).map_err(|e| {
                BackendError::Internal(format!("invalid extra_ca_pem configuration: {e}"))
            })?;
        }

        let injected_secrets: Option<InjectedSecretDir> = if req.workspace.secrets.is_empty() {
            None
        } else {
            let Some((vault, ram_root)) = &self.secret_vault else {
                return Err(BackendError::PolicyDenied(
                    "workspace declares secrets but alembicd has no secret_vault configured (fail closed)"
                        .to_string(),
                ));
            };
            if !is_ram_backed_mount(ram_root) {
                return Err(BackendError::PolicyDenied(format!(
                    "secret RAM root {} is not a verified tmpfs/ramfs mount (fail closed)",
                    ram_root.display()
                )));
            }
            let _ = sweep_stale_ram_dirs(ram_root, RAM_DIR_PREFIX);
            let ram_guard = create_private_run_dir(ram_root, "alembic-sec")
                .map_err(|e| BackendError::Internal(format!("create secret RAM dir: {e}")))?;
            let ram_dir = ram_guard.path().to_path_buf();
            drop(ram_guard);
            let injected = {
                let guard = vault.lock().map_err(|_| {
                    BackendError::Internal("secret vault lock poisoned".to_string())
                })?;
                guard
                    .inject_many_into_ram_dir(&ram_dir, &req.workspace.id, &req.workspace.secrets)
                    .map_err(|e| {
                        BackendError::PolicyDenied(format!("secret injection failed: {e}"))
                    })?
            };
            Some(injected)
        };

        let _run_guard = create_private_run_dir(&self.runtime_dir, "run").map_err(|e| {
            BackendError::Internal(format!(
                "create run dir under {}: {e}",
                self.runtime_dir.display()
            ))
        })?;
        let run_dir = _run_guard.path().to_path_buf();

        let (egress_proxy_handle, egress_bridge) = match egress_pol {
            Some(pol) => {
                let (h, b) = self.spawn_egress_proxy_for_policy(pol, next_vsock_cid(), &run_dir)?;
                (Some(h), Some(b))
            }
            None => (None, None),
        };

        let limits = self.build_limits(self.box_memory_mib);

        let cfg = BoxConfig {
            kernel: self.assets.kernel.clone(),
            initramfs: self.assets.initramfs.clone(),
            rootfs_dir,
            state: Some(StateMount {
                host_dir: req.branch_path.clone(),
                read_only: false,
            }),
            secrets_dir: injected_secrets.as_ref().map(|d| d.dir().to_path_buf()),
            vsock: None,
            egress_vsock: egress_bridge,
            planner_vsock: None,
            pty_vsock: None,
            memory_mib: self.box_memory_mib,
            cpus: self.box_cpus,
            limits: Some(limits),
            runtime_dir: run_dir,
            command_override: req.command.clone(),
            cloud_hypervisor_bin: self.assets.cloud_hypervisor_bin.clone(),
            virtiofsd_bin: self.assets.virtiofsd_bin.clone(),
        };

        let res = run_ephemeral_with_cancel_fn(
            &cfg,
            req.timeout,
            || {
                self.is_shutdown()
                    || req
                        .cancel
                        .as_ref()
                        .is_some_and(|c| c.load(Ordering::Acquire))
            },
            on_vmm_pid,
            |chunk| on_chunk(chunk),
        );
        drop(injected_secrets);
        drop(egress_proxy_handle);
        let outcome = res.map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(WorkspaceExecOutcome {
            exit_code: outcome.exit_code,
            output: outcome.serial_log,
        })
    }
}

impl AgentSessionExecutor for VmmWorkspaceExecutor {
    fn run_agent_session(
        &self,
        req: &AgentSessionRequest,
        input_rx: mpsc::Receiver<AgentIoEvent>,
        on_output: &(dyn Fn(&[u8]) -> bool + Sync),
        cancel: Arc<AtomicBool>,
        spawn_planner_listener: SpawnPlannerListenerFn,
    ) -> Result<AgentSessionOutcome, BackendError> {
        let rootfs_dir = self.resolve_rootfs(Some(&req.rootfs))?;
        let egress_pol = match &req.egress {
            EgressClass::None => None,
            EgressClass::Unrestricted => {
                return Err(BackendError::PolicyDenied(
                    "unrestricted egress is forbidden for Planner Box sessions".to_string(),
                ));
            }
            EgressClass::Restricted { policy_id } => {
                let Some(pol) = self.egress_policies.get(policy_id) else {
                    return Err(BackendError::PolicyDenied(format!(
                        "restricted egress policy '{policy_id}' has no allowlisted targets in alembicd (fail closed)"
                    )));
                };
                if pol.allowed_targets.is_empty() {
                    return Err(BackendError::PolicyDenied(format!(
                        "restricted egress policy '{policy_id}' has empty allowlist (fail closed)"
                    )));
                }
                Some(pol.clone())
            }
        };

        if egress_pol.is_some()
            && let Some(ca_pem) = self.extra_ca_pem.as_deref()
        {
            build_tls_client_config(Some(ca_pem)).map_err(|e| {
                BackendError::Internal(format!("invalid extra_ca_pem configuration: {e}"))
            })?;
        }

        let _run_guard = create_private_run_dir(&self.runtime_dir, "agent").map_err(|e| {
            BackendError::Internal(format!(
                "create agent run dir under {}: {e}",
                self.runtime_dir.display()
            ))
        })?;
        let run_dir = _run_guard.path().to_path_buf();
        let cid = next_vsock_cid();

        let (egress_proxy_handle, egress_bridge) = match egress_pol {
            Some(pol) => {
                let (h, b) = self.spawn_egress_proxy_for_policy(pol, cid, &run_dir)?;
                (Some(h), Some(b))
            }
            None => (None, None),
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let planner_sock = run_dir.join(format!("vsock.sock_{DEFAULT_PLANNER_VSOCK_PORT}"));
        let planner_listener = Self::bind_private_vsock_listener(&planner_sock, "planner")?;
        let planner_thread = spawn_planner_listener(planner_listener, Arc::clone(&stop_flag));

        let pty_sock = run_dir.join(format!("vsock.sock_{DEFAULT_PTY_VSOCK_PORT}"));
        let pty_listener = Self::bind_private_vsock_listener(&pty_sock, "pty")?;
        pty_listener
            .set_nonblocking(true)
            .map_err(|e| BackendError::Internal(format!("set pty listener nonblocking: {e}")))?;

        let limits = self.build_limits(self.agent_memory_mib);

        let cfg = BoxConfig {
            kernel: self.assets.kernel.clone(),
            initramfs: self.assets.initramfs.clone(),
            rootfs_dir,
            state: None,
            secrets_dir: None,
            vsock: None,
            egress_vsock: egress_bridge,
            planner_vsock: Some(HostVsockBridge {
                cid,
                host_vsock_port: DEFAULT_PLANNER_VSOCK_PORT,
            }),
            pty_vsock: Some(HostVsockBridge {
                cid,
                host_vsock_port: DEFAULT_PTY_VSOCK_PORT,
            }),
            memory_mib: self.agent_memory_mib,
            cpus: self.box_cpus,
            limits: Some(limits),
            runtime_dir: run_dir,
            command_override: req.command.clone(),
            cloud_hypervisor_bin: self.assets.cloud_hypervisor_bin.clone(),
            virtiofsd_bin: self.assets.virtiofsd_bin.clone(),
        };

        let mut running = match boot_box(&cfg) {
            Ok(r) => r,
            Err(e) => {
                stop_flag.store(true, Ordering::Release);
                let _ = planner_thread.join();
                drop(egress_proxy_handle);
                return Err(BackendError::Internal(e.to_string()));
            }
        };

        let deadline = Instant::now() + req.ttl;
        let stop_pty = Arc::clone(&stop_flag);
        let cancel_pty = Arc::clone(&cancel);

        let outcome = std::thread::scope(|scope| {
            let pty_handle = scope.spawn(move || {
                let mut stream = loop {
                    if stop_pty.load(Ordering::Acquire) {
                        return;
                    }
                    match pty_listener.accept() {
                        Ok((s, _)) => {
                            let _ = s.set_nonblocking(false);
                            let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
                            let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                            break s;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => return,
                    }
                };

                let Ok(mut stream_tx) = stream.try_clone() else {
                    return;
                };
                let stop_in = Arc::clone(&stop_pty);
                let in_handle = thread::spawn(move || {
                    loop {
                        if stop_in.load(Ordering::Acquire) {
                            break;
                        }
                        match input_rx.recv_timeout(Duration::from_millis(100)) {
                            Ok(AgentIoEvent::Input(bytes)) => {
                                let mut ok = true;
                                for chunk in bytes.chunks(64 * 1024) {
                                    let mut hdr = [0u8; 5];
                                    hdr[0] = 0x01;
                                    hdr[1..5].copy_from_slice(&(chunk.len() as u32).to_be_bytes());
                                    if stream_tx.write_all(&hdr).is_err()
                                        || stream_tx.write_all(chunk).is_err()
                                    {
                                        ok = false;
                                        break;
                                    }
                                }
                                if !ok {
                                    break;
                                }
                                let _ = stream_tx.flush();
                            }
                            Ok(AgentIoEvent::Resize { rows, cols }) => {
                                let mut pkt = [0u8; 9];
                                pkt[0] = 0x02;
                                pkt[1..5].copy_from_slice(&4u32.to_be_bytes());
                                pkt[5..7].copy_from_slice(&rows.to_be_bytes());
                                pkt[7..9].copy_from_slice(&cols.to_be_bytes());
                                if stream_tx.write_all(&pkt).is_err() {
                                    break;
                                }
                                let _ = stream_tx.flush();
                            }
                            Ok(AgentIoEvent::StdinEof) => {
                                // Piped stdin reached EOF; keep session and resize relay alive until guest exits.
                                continue;
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                });

                let mut sanitizer = PtySanitizer::new();
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let clean = sanitizer.push(&buf[..n]);
                            if !clean.is_empty() && !on_output(&clean) {
                                cancel_pty.store(true, Ordering::Release);
                                break;
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                            ) =>
                        {
                            if stop_pty.load(Ordering::Acquire) {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = in_handle.join();
            });

            let mut timed_out = false;
            let exit_code = loop {
                if let Ok(Some(status)) = running.try_wait_vmm() {
                    let code = if !status.success() {
                        status.code().unwrap_or(1)
                    } else {
                        let serial = running.read_bounded_serial_tail();
                        alembic_vmm::parse_guest_exit_code(&serial).unwrap_or(1)
                    };
                    break code;
                }
                if cancel.load(Ordering::Acquire) || self.is_shutdown() {
                    break 130;
                }
                if Instant::now() >= deadline {
                    timed_out = true;
                    break 124;
                }
                thread::sleep(Duration::from_millis(5));
            };

            // Give the PTY relay a brief moment to drain trailing guest bytes after clean exit.
            if exit_code != 130 && !timed_out {
                let drain = Instant::now() + Duration::from_millis(200);
                while !pty_handle.is_finished() && Instant::now() < drain {
                    thread::sleep(Duration::from_millis(10));
                }
            }

            stop_flag.store(true, Ordering::Release);
            let _ = stop_box(running);
            let _ = pty_handle.join();
            AgentSessionOutcome {
                exit_code,
                timed_out,
            }
        });

        let _ = planner_thread.join();
        drop(egress_proxy_handle);
        Ok(outcome)
    }
}

impl WorkspaceExecutor for VmmWorkspaceExecutor {
    fn execute(&self, req: &WorkspaceExecRequest) -> Result<WorkspaceExecOutcome, BackendError> {
        self.execute_inner(req, &|_| {}, &|_| {})
    }

    fn execute_with_pid_hook(
        &self,
        req: &WorkspaceExecRequest,
        on_vmm_pid: &dyn Fn(u32),
    ) -> Result<WorkspaceExecOutcome, BackendError> {
        self.execute_inner(req, on_vmm_pid, &|_| {})
    }

    fn execute_streaming(
        &self,
        req: &WorkspaceExecRequest,
        on_vmm_pid: &dyn Fn(u32),
        on_chunk: &dyn Fn(&str),
    ) -> Result<WorkspaceExecOutcome, BackendError> {
        self.execute_inner(req, on_vmm_pid, on_chunk)
    }
}
