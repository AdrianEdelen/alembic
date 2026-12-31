//! Control API RPC helpers, view models, and terminal/formatting utilities.

#![forbid(unsafe_code)]

use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use alembic_control_api::{ControlRequest, ControlResponse, ControlResult, ErrorCode, call_unix};
use alembic_gatekeeper::{HostPolicy, Integrity, MAX_ID_LEN, Sensitivity};
use serde::Serialize;
use state_btrfs::{Branch, Lease, Snapshot, Volume, VolumeMode};

use crate::cli::CliError;

static BRANCH_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn sanitize_for_terminal(s: &str) -> String {
    let mut san = alembic_vmm::PtySanitizer::new();
    String::from_utf8_lossy(&san.push(s.as_bytes())).into_owned()
}

pub(crate) fn current_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn generate_branch_id() -> String {
    let seq = BRANCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() % 1_000_000_000);
    format!("b-{}-{ms}-{seq}", std::process::id())
}

pub(crate) fn default_image_alias(image_ref: &str) -> String {
    let tail = image_ref.rsplit('/').next().unwrap_or(image_ref);
    let base = tail.split('@').next().unwrap_or(tail);
    let mut out = String::new();
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '.');
    let chosen = if trimmed.is_empty() { "image" } else { trimmed };
    chosen.chars().take(MAX_ID_LEN).collect()
}

pub(crate) fn unwrap_response(resp: ControlResponse) -> Result<ControlResult, CliError> {
    match resp {
        ControlResponse::Ok { result } => Ok(result),
        ControlResponse::Error {
            code,
            message,
            spec_hash,
            reasons,
        } => Err(CliError::Rpc {
            code,
            message,
            spec_hash,
            reasons,
        }),
        other => Err(CliError::Io(format!(
            "unexpected streaming response frame: {other:?}"
        ))),
    }
}

pub(crate) fn send_rpc(socket: &Path, req: &ControlRequest) -> Result<ControlResult, CliError> {
    let resp = call_unix(socket, req).map_err(|e| {
        CliError::Io(format!(
            "connect/call control socket {}: {e}",
            socket.display()
        ))
    })?;
    unwrap_response(resp)
}

pub(crate) struct StatusSnapshot {
    pub(crate) volumes: Vec<Volume>,
    pub(crate) snapshots: Vec<Snapshot>,
    pub(crate) branches: Vec<Branch>,
    pub(crate) policy: Option<HostPolicy>,
}

pub(crate) fn fetch_status_and_policy(socket: &Path) -> Result<StatusSnapshot, CliError> {
    let (volumes, snapshots, branches) = match send_rpc(socket, &ControlRequest::Status {})? {
        ControlResult::Status {
            volumes,
            snapshots,
            branches,
        } => (volumes, snapshots, branches),
        other => {
            return Err(CliError::Io(format!(
                "unexpected Status response: {other:?}"
            )));
        }
    };

    let policy = match send_rpc(socket, &ControlRequest::GetHostPolicy {}) {
        Ok(ControlResult::HostPolicy { policy }) => Some(policy),
        Ok(other) => {
            return Err(CliError::Io(format!(
                "unexpected GetHostPolicy response: {other:?}"
            )));
        }
        Err(CliError::Rpc {
            code: ErrorCode::Unauthorized,
            ..
        }) => None,
        Err(e) => return Err(e),
    };

    Ok(StatusSnapshot {
        volumes,
        snapshots,
        branches,
        policy,
    })
}

#[derive(Debug, Serialize)]
pub(crate) struct VolumeView {
    pub(crate) name: String,
    pub(crate) mode: VolumeMode,
    pub(crate) head: String,
    pub(crate) lease: Lease,
    pub(crate) sensitivity: Option<Sensitivity>,
    pub(crate) integrity: Option<Integrity>,
    pub(crate) snapshots: Vec<Snapshot>,
}

#[derive(Debug, Serialize)]
pub(crate) struct StatusView {
    pub(crate) volumes: Vec<VolumeView>,
    pub(crate) branches: Vec<Branch>,
    pub(crate) trusted_override_pubkeys_hex: Vec<String>,
    pub(crate) allowed_restricted_tainted_policies: Vec<String>,
}

pub(crate) fn build_volume_views(
    volumes: Vec<Volume>,
    snapshots: &[Snapshot],
    policy: Option<&HostPolicy>,
) -> Vec<VolumeView> {
    volumes
        .into_iter()
        .map(|v| {
            let pvol = policy.and_then(|p| p.volumes.iter().find(|pv| pv.id == v.name));
            let vol_snaps = snapshots
                .iter()
                .filter(|s| s.volume == v.name)
                .cloned()
                .collect();
            VolumeView {
                name: v.name,
                mode: v.mode,
                head: v.head,
                lease: v.lease,
                sensitivity: pvol.map(|pv| pv.sensitivity),
                integrity: pvol.map(|pv| pv.integrity),
                snapshots: vol_snaps,
            }
        })
        .collect()
}

pub(crate) fn fmt_mode(m: VolumeMode) -> &'static str {
    match m {
        VolumeMode::Branchable => "branchable",
        VolumeMode::Exclusive => "exclusive",
    }
}

pub(crate) fn fmt_sensitivity(s: Option<Sensitivity>) -> &'static str {
    match s {
        Some(Sensitivity::Sensitive) => "sensitive",
        Some(Sensitivity::Public) => "public",
        None => "unknown",
    }
}

pub(crate) fn fmt_integrity(i: Option<Integrity>) -> &'static str {
    match i {
        Some(Integrity::Trusted) => "trusted",
        Some(Integrity::Untrusted) => "untrusted",
        None => "unknown",
    }
}

pub(crate) fn fmt_lease(l: &Lease) -> String {
    match l {
        Lease::None => "none".to_string(),
        Lease::Permanent(h) => format!("permanent({h})"),
        Lease::Maint(b) => format!("maint({b})"),
    }
}

pub(crate) fn write_json<W: Write, T: Serialize>(out: &mut W, value: &T) -> Result<(), CliError> {
    let mut s = serde_json::to_string_pretty(value)
        .map_err(|e| CliError::Io(format!("serialize JSON: {e}")))?;
    s.push('\n');
    out.write_all(s.as_bytes())
        .map_err(|e| CliError::Io(e.to_string()))
}
