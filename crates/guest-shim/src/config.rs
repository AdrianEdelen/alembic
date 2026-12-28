//! Pure configuration and kernel command-line parsing for `alembic-guest-shim`.
//!
//! Kept strictly free of syscalls and I/O so all parsing logic is unit-testable.

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShimConfig {
    /// Mount `state` virtiofs share read-only (`alembic.state_ro=1`).
    pub state_ro: bool,
    /// Skip mounting `state` virtiofs share (`alembic.no_state=1`).
    pub no_state: bool,
    /// Optional virtiofs tag to pivot/chroot into when booting from initramfs (`alembic.root_tag=<tag>`).
    pub root_tag: Option<String>,
    /// Guest `AF_VSOCK` port to accept host connections on (`alembic.vsock_port=<u32>`).
    pub vsock_port: Option<u32>,
    /// Guest loopback TCP port to bridge vsock traffic to (`alembic.app_port=<u16>`).
    pub app_port: Option<u16>,
    /// Mount read-only `secrets` virtiofs share at `/run/alembic/secrets` (`alembic.secrets=1`).
    pub has_secrets: bool,
    /// Host `AF_VSOCK` CID=2 port for outbound L7 egress proxy (`alembic.egress_vsock_port=<u32>`).
    pub egress_vsock_port: Option<u32>,
    /// Guest `127.0.0.1:<port>` TCP port bridged to `egress_vsock_port` (`alembic.egress_local_port=<u16>`).
    pub egress_local_port: Option<u16>,
}

impl ShimConfig {
    /// Parse Linux `/proc/cmdline` tokens into `ShimConfig`.
    /// Stops before `--` (tokens after `--` are passed to `/init` as `argv`).
    pub fn parse_cmdline(cmdline: &str) -> Self {
        let mut cfg = Self::default();
        for token in cmdline.split_whitespace() {
            if token == "--" {
                break;
            }
            if let Some(val) = token.strip_prefix("alembic.state_ro=") {
                cfg.state_ro = val == "1" || val == "true";
            } else if let Some(val) = token.strip_prefix("alembic.no_state=") {
                cfg.no_state = val == "1" || val == "true";
            } else if let Some(val) = token.strip_prefix("alembic.root_tag=") {
                if !val.is_empty() {
                    cfg.root_tag = Some(val.to_string());
                }
            } else if let Some(val) = token.strip_prefix("alembic.vsock_port=") {
                cfg.vsock_port = val.parse::<u32>().ok().filter(|&p| p > 0);
            } else if let Some(val) = token.strip_prefix("alembic.app_port=") {
                cfg.app_port = val.parse::<u16>().ok().filter(|&p| p > 0);
            } else if let Some(val) = token.strip_prefix("alembic.secrets=") {
                cfg.has_secrets = val == "1" || val == "true";
            } else if let Some(val) = token.strip_prefix("alembic.egress_vsock_port=") {
                cfg.egress_vsock_port = val.parse::<u32>().ok().filter(|&p| p > 0);
            } else if let Some(val) = token.strip_prefix("alembic.egress_local_port=") {
                cfg.egress_local_port = val.parse::<u16>().ok().filter(|&p| p > 0);
            }
        }
        cfg
    }

    /// Returns `Some((vsock_port, app_port))` when both inbound bridge endpoints are configured.
    pub fn vsock_bridge(&self) -> Option<(u32, u16)> {
        match (self.vsock_port, self.app_port) {
            (Some(vp), Some(ap)) => Some((vp, ap)),
            _ => None,
        }
    }

    /// Returns `Some((host_vsock_port, guest_local_port))` when outbound egress bridge is configured.
    pub fn egress_bridge(&self) -> Option<(u32, u16)> {
        match (self.egress_vsock_port, self.egress_local_port) {
            (Some(vp), Some(lp)) => Some((vp, lp)),
            _ => None,
        }
    }
}

/// Parse newline-delimited `/etc/alembic/argv` baked into the RO FFI image.
/// Empty trailing lines are ignored; internal non-empty lines become argv elements.
pub fn parse_argv_file(contents: &str) -> Result<Vec<String>, String> {
    let args: Vec<String> = contents
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if args.is_empty() {
        return Err("empty /etc/alembic/argv".to_string());
    }
    Ok(args)
}

/// Resolve the command to execute: CLI args passed to `/init` after `--` override
/// the baked `/etc/alembic/argv` (used for ephemeral workspace commands).
pub fn resolve_command(
    cli_args: &[String],
    argv_file: Option<&str>,
) -> Result<Vec<String>, String> {
    if !cli_args.is_empty() {
        return Ok(cli_args.to_vec());
    }
    match argv_file {
        Some(contents) => parse_argv_file(contents),
        None => Err("no command passed and /etc/alembic/argv missing".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_service_cmdline() {
        let cmdline = "console=ttyS0 rdinit=/init alembic.root_tag=rootfs alembic.state_ro=1 alembic.vsock_port=8080 alembic.app_port=8080 alembic.secrets=1 alembic.egress_vsock_port=3128 alembic.egress_local_port=3128";
        let cfg = ShimConfig::parse_cmdline(cmdline);
        assert!(cfg.state_ro);
        assert!(!cfg.no_state);
        assert!(cfg.has_secrets);
        assert_eq!(cfg.root_tag.as_deref(), Some("rootfs"));
        assert_eq!(cfg.vsock_bridge(), Some((8080, 8080)));
        assert_eq!(cfg.egress_bridge(), Some((3128, 3128)));
    }

    #[test]
    fn stops_parsing_at_double_dash() {
        let cmdline = "console=ttyS0 alembic.state_ro=0 -- /bin/busybox echo alembic.state_ro=1";
        let cfg = ShimConfig::parse_cmdline(cmdline);
        assert!(!cfg.state_ro);
        assert_eq!(cfg.vsock_bridge(), None);
    }

    #[test]
    fn rejects_partial_or_zero_bridge_ports() {
        let partial = ShimConfig::parse_cmdline("alembic.vsock_port=8080");
        assert_eq!(partial.vsock_bridge(), None);

        let zero = ShimConfig::parse_cmdline("alembic.vsock_port=0 alembic.app_port=8080");
        assert_eq!(zero.vsock_bridge(), None);
    }

    #[test]
    fn parses_argv_file_and_handles_overrides() {
        let baked = "/bin/miniserve\n--interfaces\n127.0.0.1\n--port\n8080\n/var/lib/app\n";
        let resolved = resolve_command(&[], Some(baked)).expect("should parse baked argv");
        assert_eq!(
            resolved,
            vec![
                "/bin/miniserve",
                "--interfaces",
                "127.0.0.1",
                "--port",
                "8080",
                "/var/lib/app"
            ]
        );

        let override_cmd = vec!["/bin/busybox".to_string(), "ls".to_string()];
        assert_eq!(
            resolve_command(&override_cmd, Some(baked)).unwrap(),
            override_cmd
        );

        assert!(parse_argv_file("\n\n").is_err());
        assert!(resolve_command(&[], None).is_err());
    }
}
