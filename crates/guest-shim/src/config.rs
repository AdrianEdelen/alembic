//! Pure configuration and kernel command-line parsing for `pureos-guest-shim`.
//!
//! Kept strictly free of syscalls and I/O so all parsing logic is unit-testable.

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShimConfig {
    /// Mount `state` virtiofs share read-only (`pureos.state_ro=1`).
    pub state_ro: bool,
    /// Skip mounting `state` virtiofs share (`pureos.no_state=1`).
    pub no_state: bool,
    /// Optional virtiofs tag to pivot/chroot into when booting from initramfs (`pureos.root_tag=<tag>`).
    pub root_tag: Option<String>,
    /// Guest `AF_VSOCK` port to accept host connections on (`pureos.vsock_port=<u32>`).
    pub vsock_port: Option<u32>,
    /// Guest loopback TCP port to bridge vsock traffic to (`pureos.app_port=<u16>`).
    pub app_port: Option<u16>,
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
            if let Some(val) = token.strip_prefix("pureos.state_ro=") {
                cfg.state_ro = val == "1" || val == "true";
            } else if let Some(val) = token.strip_prefix("pureos.no_state=") {
                cfg.no_state = val == "1" || val == "true";
            } else if let Some(val) = token.strip_prefix("pureos.root_tag=") {
                if !val.is_empty() {
                    cfg.root_tag = Some(val.to_string());
                }
            } else if let Some(val) = token.strip_prefix("pureos.vsock_port=") {
                cfg.vsock_port = val.parse::<u32>().ok().filter(|&p| p > 0);
            } else if let Some(val) = token.strip_prefix("pureos.app_port=") {
                cfg.app_port = val.parse::<u16>().ok().filter(|&p| p > 0);
            }
        }
        cfg
    }

    /// Returns `Some((vsock_port, app_port))` when both bridge endpoints are configured.
    pub fn vsock_bridge(&self) -> Option<(u32, u16)> {
        match (self.vsock_port, self.app_port) {
            (Some(vp), Some(ap)) => Some((vp, ap)),
            _ => None,
        }
    }
}

/// Parse newline-delimited `/etc/pureos/argv` baked into the RO FFI image.
/// Empty trailing lines are ignored; internal non-empty lines become argv elements.
pub fn parse_argv_file(contents: &str) -> Result<Vec<String>, String> {
    let args: Vec<String> = contents
        .lines()
        .map(str::trim_end_matches_cr)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if args.is_empty() {
        return Err("empty /etc/pureos/argv".to_string());
    }
    Ok(args)
}

trait StrExt {
    fn trim_end_matches_cr(&self) -> &str;
}

impl StrExt for str {
    fn trim_end_matches_cr(&self) -> &str {
        self.strip_suffix('\r').unwrap_or(self)
    }
}

/// Resolve the command to execute: CLI args passed to `/init` after `--` override
/// the baked `/etc/pureos/argv` (used for ephemeral workspace commands).
pub fn resolve_command(
    cli_args: &[String],
    argv_file: Option<&str>,
) -> Result<Vec<String>, String> {
    if !cli_args.is_empty() {
        return Ok(cli_args.to_vec());
    }
    match argv_file {
        Some(contents) => parse_argv_file(contents),
        None => Err("no command passed and /etc/pureos/argv missing".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_service_cmdline() {
        let cmdline = "console=ttyS0 rdinit=/init pureos.root_tag=rootfs pureos.state_ro=1 pureos.vsock_port=8080 pureos.app_port=8080";
        let cfg = ShimConfig::parse_cmdline(cmdline);
        assert!(cfg.state_ro);
        assert!(!cfg.no_state);
        assert_eq!(cfg.root_tag.as_deref(), Some("rootfs"));
        assert_eq!(cfg.vsock_bridge(), Some((8080, 8080)));
    }

    #[test]
    fn stops_parsing_at_double_dash() {
        let cmdline = "console=ttyS0 pureos.state_ro=0 -- /bin/busybox echo pureos.state_ro=1";
        let cfg = ShimConfig::parse_cmdline(cmdline);
        assert!(!cfg.state_ro);
        assert_eq!(cfg.vsock_bridge(), None);
    }

    #[test]
    fn rejects_partial_or_zero_bridge_ports() {
        let partial = ShimConfig::parse_cmdline("pureos.vsock_port=8080");
        assert_eq!(partial.vsock_bridge(), None);

        let zero = ShimConfig::parse_cmdline("pureos.vsock_port=0 pureos.app_port=8080");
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
