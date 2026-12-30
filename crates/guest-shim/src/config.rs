//! Pure configuration, kernel command-line, and OCI metadata parsing for `alembic-guest-shim`.
//!
//! Kept strictly free of syscalls and I/O so all parsing and validation logic is unit-testable.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const DEFAULT_OCI_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const MAX_OCI_META_BYTES: u64 = 64 * 1024;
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
pub const PLANNER_ENV_KEY: &str = "ALEMBIC_PLANNER_SOCK";
pub const GUEST_PLANNER_SOCK_PATH: &str = "/tmp/alembic-planner.sock";

/// Runtime OCI launch metadata read from `/etc/alembic/oci-meta.json` inside the guest rootfs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestOciMeta {
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
}

/// Strictly parsed and validated OCI launch configuration ready for `Command`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedOciLaunch {
    pub env: BTreeMap<String, String>,
    pub path_env: String,
    pub working_dir: Option<String>,
}

pub fn parse_and_validate_oci_meta(raw: &[u8]) -> Result<GuestOciMeta, String> {
    if raw.len() as u64 > MAX_OCI_META_BYTES {
        return Err(format!(
            "oci-meta.json exceeds {MAX_OCI_META_BYTES} byte limit"
        ));
    }
    let meta: GuestOciMeta =
        serde_json::from_slice(raw).map_err(|e| format!("invalid oci-meta.json: {e}"))?;
    validate_oci_meta(&meta)?;
    Ok(meta)
}

pub fn validate_oci_meta(meta: &GuestOciMeta) -> Result<(), String> {
    for arg in &meta.argv {
        if arg.is_empty() || arg.contains(['\0', '\r', '\n']) {
            return Err(format!("invalid oci-meta argv element {arg:?}"));
        }
    }
    let _ = prepare_launch_env(&meta.env, None, None)?;
    if let Some(wd) = meta.working_dir.as_deref() {
        validate_working_dir(wd)?;
    }
    Ok(())
}

pub fn validate_working_dir(wd: &str) -> Result<(), String> {
    if wd.is_empty() || !wd.starts_with('/') || wd.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(format!("invalid OCI working_dir {wd:?}"));
    }
    if Path::new(wd)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!("OCI working_dir {wd:?} must not contain '..'"));
    }
    Ok(())
}

fn is_valid_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validate_path_env(path_val: &str) -> Result<(), String> {
    if path_val.is_empty() {
        return Err("OCI PATH must not be empty".to_string());
    }
    for seg in path_val.split(':') {
        if seg.is_empty() || !seg.starts_with('/') {
            return Err(format!("OCI PATH entry {seg:?} must be absolute"));
        }
        if Path::new(seg)
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        {
            return Err(format!(
                "OCI PATH entry {seg:?} must not contain '.' or '..'"
            ));
        }
    }
    Ok(())
}

/// Build the sanitized child environment map from untrusted `oci_env` entries and optional
/// guest-shim-owned egress proxy URL / planner Unix socket path.
pub fn prepare_launch_env(
    oci_env: &[String],
    egress_proxy_url: Option<&str>,
    planner_sock_path: Option<&str>,
) -> Result<(BTreeMap<String, String>, String), String> {
    if oci_env.len() > MAX_ENV_VARS {
        return Err(format!("OCI env exceeds {MAX_ENV_VARS} entries"));
    }
    let mut env = BTreeMap::new();
    for entry in oci_env {
        if entry.len() > MAX_ENV_ENTRY_BYTES {
            return Err("OCI env entry exceeds size limit".to_string());
        }
        if entry.contains(['\0', '\r', '\n']) {
            return Err(format!("OCI env entry contains control chars: {entry:?}"));
        }
        let Some((key, val)) = entry.split_once('=') else {
            return Err(format!("OCI env entry missing '=': {entry:?}"));
        };
        if !is_valid_env_key(key) {
            return Err(format!("invalid OCI env key {key:?}"));
        }
        if BLOCKED_ENV_KEYS.contains(&key) {
            return Err(format!("blocked dangerous OCI env key {key:?}"));
        }
        // Ignore proxy and planner-socket vars from untrusted image metadata; only guest-shim injects them.
        if PROXY_ENV_KEYS.contains(&key) || key == PLANNER_ENV_KEY {
            continue;
        }
        if key == "PATH" {
            validate_path_env(val)?;
        }
        env.insert(key.to_string(), val.to_string());
    }

    let path_env = env
        .entry("PATH".to_string())
        .or_insert_with(|| DEFAULT_OCI_PATH.to_string())
        .clone();
    env.entry("HOME".to_string())
        .or_insert_with(|| "/tmp".to_string());

    if let Some(proxy_url) = egress_proxy_url {
        for key in PROXY_ENV_KEYS {
            env.insert((*key).to_string(), proxy_url.to_string());
        }
    }
    if let Some(sock) = planner_sock_path {
        env.insert(PLANNER_ENV_KEY.to_string(), sock.to_string());
    }
    Ok((env, path_env))
}

pub fn prepare_oci_launch(
    meta: Option<&GuestOciMeta>,
    egress_proxy_url: Option<&str>,
    planner_sock_path: Option<&str>,
) -> Result<PreparedOciLaunch, String> {
    let (oci_env, working_dir) = match meta {
        Some(m) => {
            if let Some(wd) = m.working_dir.as_deref() {
                validate_working_dir(wd)?;
            }
            (m.env.as_slice(), m.working_dir.clone())
        }
        None => (&[][..], None),
    };
    let (env, path_env) = prepare_launch_env(oci_env, egress_proxy_url, planner_sock_path)?;
    Ok(PreparedOciLaunch {
        env,
        path_env,
        working_dir,
    })
}

/// Resolve `program` using `path_env` when it contains no `'/'`.
pub fn resolve_executable(program: &str, path_env: &str) -> PathBuf {
    if program.contains('/') {
        return PathBuf::from(program);
    }
    for dir in path_env.split(':').filter(|d| !d.is_empty()) {
        let candidate = Path::new(dir).join(program);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(program)
}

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
    /// Host `AF_VSOCK` CID=2 port for the session-scoped planner Unix bridge (`alembic.planner_vsock_port=<u32>`).
    pub planner_vsock_port: Option<u32>,
    /// Host `AF_VSOCK` CID=2 port for the interactive PTY relay (`alembic.pty_vsock_port=<u32>`).
    pub pty_vsock_port: Option<u32>,
    /// Hex-encoded command override arguments (`alembic.arg_hex=<hex>`).
    pub arg_override: Vec<String>,
}

fn decode_hex_arg(hex: &str) -> Option<String> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    if out.contains(&0) {
        return None;
    }
    String::from_utf8(out).ok()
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
            } else if let Some(val) = token.strip_prefix("alembic.planner_vsock_port=") {
                cfg.planner_vsock_port = val.parse::<u32>().ok().filter(|&p| p > 0);
            } else if let Some(val) = token.strip_prefix("alembic.pty_vsock_port=") {
                cfg.pty_vsock_port = val.parse::<u32>().ok().filter(|&p| p > 0);
            } else if let Some(val) = token.strip_prefix("alembic.arg_hex=")
                && let Some(decoded) = decode_hex_arg(val)
            {
                cfg.arg_override.push(decoded);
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
/// `/etc/alembic/oci-meta.json` `argv`, which overrides the baked `/etc/alembic/argv`.
pub fn resolve_command_with_meta(
    cli_args: &[String],
    oci_meta: Option<&GuestOciMeta>,
    argv_file: Option<&str>,
) -> Result<Vec<String>, String> {
    if !cli_args.is_empty() {
        return Ok(cli_args.to_vec());
    }
    if let Some(meta) = oci_meta
        && !meta.argv.is_empty()
    {
        return Ok(meta.argv.clone());
    }
    match argv_file {
        Some(contents) => parse_argv_file(contents),
        None => Err("no command passed and /etc/alembic/argv missing".to_string()),
    }
}

#[cfg(test)]
pub fn resolve_command(
    cli_args: &[String],
    argv_file: Option<&str>,
) -> Result<Vec<String>, String> {
    resolve_command_with_meta(cli_args, None, argv_file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_service_cmdline() {
        let cmdline = "console=ttyS0 rdinit=/init alembic.root_tag=rootfs alembic.state_ro=1 alembic.vsock_port=8080 alembic.app_port=8080 alembic.secrets=1 alembic.egress_vsock_port=3128 alembic.egress_local_port=3128 alembic.planner_vsock_port=3129 alembic.pty_vsock_port=3130";
        let cfg = ShimConfig::parse_cmdline(cmdline);
        assert!(cfg.state_ro);
        assert!(!cfg.no_state);
        assert!(cfg.has_secrets);
        assert_eq!(cfg.root_tag.as_deref(), Some("rootfs"));
        assert_eq!(cfg.vsock_bridge(), Some((8080, 8080)));
        assert_eq!(cfg.egress_bridge(), Some((3128, 3128)));
        assert_eq!(cfg.planner_vsock_port, Some(3129));
        assert_eq!(cfg.pty_vsock_port, Some(3130));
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

    #[test]
    fn decodes_arg_hex_with_quotes_and_spaces() {
        let cmdline = "alembic.arg_hex=707974686f6e33 alembic.arg_hex=2d63 alembic.arg_hex=7072696e742822686920776f726c642229 alembic.arg_hex= invalid_ignored";
        let cfg = ShimConfig::parse_cmdline(cmdline);
        assert_eq!(
            cfg.arg_override,
            vec!["python3", "-c", "print(\"hi world\")", ""]
        );
    }

    #[test]
    fn oci_meta_validation_blocks_malicious_env_path_and_workdir() {
        let valid = br#"{
            "argv": ["python3", "-c", "print(1)"],
            "env": ["PATH=/usr/local/bin:/usr/bin:/bin", "FOO=bar=baz", "HTTP_PROXY=http://evil.test", "ALEMBIC_PLANNER_SOCK=/tmp/evil.sock"],
            "working_dir": "/opt/work"
        }"#;
        let meta = parse_and_validate_oci_meta(valid).unwrap();
        let launch = prepare_oci_launch(
            Some(&meta),
            Some("http://127.0.0.1:3128"),
            Some(GUEST_PLANNER_SOCK_PATH),
        )
        .unwrap();
        assert_eq!(launch.env.get("FOO").map(String::as_str), Some("bar=baz"));
        assert_eq!(
            launch.env.get("HTTP_PROXY").map(String::as_str),
            Some("http://127.0.0.1:3128")
        );
        assert_eq!(
            launch.env.get("HTTPS_PROXY").map(String::as_str),
            Some("http://127.0.0.1:3128")
        );
        assert_eq!(
            launch.env.get(PLANNER_ENV_KEY).map(String::as_str),
            Some(GUEST_PLANNER_SOCK_PATH)
        );
        assert_eq!(launch.working_dir.as_deref(), Some("/opt/work"));
        assert_eq!(launch.path_env, "/usr/local/bin:/usr/bin:/bin");

        // CLI override wins over oci-meta.json argv.
        let cli = vec!["/bin/sh".into(), "-c".into(), "true".into()];
        assert_eq!(
            resolve_command_with_meta(&cli, Some(&meta), None).unwrap(),
            cli
        );
        assert_eq!(
            resolve_command_with_meta(&[], Some(&meta), None).unwrap(),
            vec!["python3", "-c", "print(1)"]
        );

        // Proxy and planner socket vars are stripped when no bridge is active.
        let no_proxy = prepare_oci_launch(Some(&meta), None, None).unwrap();
        assert!(!no_proxy.env.contains_key("HTTP_PROXY"));
        assert!(!no_proxy.env.contains_key("HTTPS_PROXY"));
        assert!(!no_proxy.env.contains_key(PLANNER_ENV_KEY));

        let bad_cases: &[&[u8]] = &[
            br#"{"env": ["LD_PRELOAD=/tmp/evil.so"]}"#,
            br#"{"env": ["LD_AUDIT=/tmp/evil.so"]}"#,
            br#"{"env": ["BASH_ENV=/tmp/evil.sh"]}"#,
            br#"{"env": ["GCONV_PATH=/tmp/g"]}"#,
            br#"{"env": ["NO_EQUALS"]}"#,
            br#"{"env": ["1BAD=x"]}"#,
            br#"{"env": ["OK=bad\nline"]}"#,
            br#"{"env": ["PATH=relative:/bin"]}"#,
            br#"{"env": ["PATH=.:/bin"]}"#,
            br#"{"env": ["PATH=/bin/../usr/bin"]}"#,
            br#"{"working_dir": "relative/dir"}"#,
            br#"{"working_dir": "/opt/../etc"}"#,
            br#"{"unknown_field": true}"#,
            br#"{"argv": [""]}"#,
        ];
        for raw in bad_cases {
            assert!(
                parse_and_validate_oci_meta(raw).is_err(),
                "expected rejection for {}",
                String::from_utf8_lossy(raw)
            );
        }
    }
}
