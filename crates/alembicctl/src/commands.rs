//! Subcommand execution handlers for `alembicctl`.

#![forbid(unsafe_code)]

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use std::sync::mpsc;

use alembic_control_api::{
    ControlRequest, ControlResult, ErrorCode, MAX_SECRET_BYTES, SecretSummary,
    call_unix_agent_with_resize, call_unix_streaming,
};
use alembic_gatekeeper::persist::{O_NOFOLLOW, atomic_write_bytes};
use alembic_gatekeeper::{
    HostPolicy, Integrity, MAX_ID_LEN, MountIntent, MountSpec, OverrideGrant, Sensitivity,
    WorkspaceReq, decode_hex_array, encode_hex, sign_override_grant, validate_id,
};
use ed25519_dalek::SigningKey;
use serde::Serialize;
use state_btrfs::{BranchIntent, DiffEntry, Volume, VolumeMode};
use zeroize::Zeroizing;

use crate::cli::{
    AgentOpts, CliError, Command, GlobalOpts, OverrideSignOpts, PromptChoice, RunOpts, parse_cli,
    usage_text,
};
use crate::client::{
    StatusView, VolumeView, build_volume_views, current_epoch_s, default_image_alias,
    fetch_status_and_policy, fmt_integrity, fmt_lease, fmt_mode, fmt_sensitivity,
    generate_branch_id, sanitize_for_terminal, send_rpc, unwrap_response, write_json,
};
use crate::transfer::{handle_volumes_export, handle_volumes_import};
use crate::tty;

const MAX_SECRET_VALUE_BYTES: usize = MAX_SECRET_BYTES;

/// Load a 32-byte Ed25519 signing seed from either a raw 32-byte file or a 64-char hex text file.
/// Enforces `O_NOFOLLOW`, regular file, and owner-only permissions (`0o077 == 0`).
pub fn load_signing_key_file(path: &Path) -> Result<Zeroizing<[u8; 32]>, CliError> {
    use std::os::unix::fs::PermissionsExt;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|e| CliError::Io(format!("read signing key {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| CliError::Io(format!("stat signing key {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(CliError::Usage(format!(
            "signing key file {} must be a regular file (symlinks rejected)",
            path.display()
        )));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(CliError::Usage(format!(
            "signing key file {} must not be group/world readable (run chmod 600)",
            path.display()
        )));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(128)
        .read_to_end(&mut bytes)
        .map_err(|e| CliError::Io(format!("read signing key {}: {e}", path.display())))?;
    if bytes.len() == 32 {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes);
        return Ok(seed);
    }
    if let Ok(text) = std::str::from_utf8(&bytes)
        && let Some(seed) = decode_hex_array::<32>(text.trim())
    {
        return Ok(Zeroizing::new(seed));
    }
    Err(CliError::Usage(format!(
        "signing key file {} must be 32 raw bytes or 64 hex characters",
        path.display()
    )))
}

fn handle_status<W: Write>(global: &GlobalOpts, out: &mut W) -> Result<(), CliError> {
    let snap = fetch_status_and_policy(&global.socket)?;
    let vol_views = build_volume_views(snap.volumes, &snap.snapshots, snap.policy.as_ref());
    let trusted_override_pubkeys_hex = snap
        .policy
        .as_ref()
        .map(|p| p.trusted_override_pubkeys_hex.clone())
        .unwrap_or_default();
    let allowed_restricted_tainted_policies = snap
        .policy
        .as_ref()
        .map(|p| p.allowed_restricted_tainted_policies.clone())
        .unwrap_or_default();

    let view = StatusView {
        volumes: vol_views,
        branches: snap.branches,
        trusted_override_pubkeys_hex,
        allowed_restricted_tainted_policies,
    };

    if global.json {
        return write_json(out, &view);
    }

    writeln!(out, "Volumes ({}):", view.volumes.len()).map_err(|e| CliError::Io(e.to_string()))?;
    for v in &view.volumes {
        writeln!(
            out,
            "  {} mode={} head={} sensitivity={} integrity={} lease={}",
            v.name,
            fmt_mode(v.mode),
            v.head,
            fmt_sensitivity(v.sensitivity),
            fmt_integrity(v.integrity),
            fmt_lease(&v.lease)
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    }

    writeln!(out, "Active branches ({}):", view.branches.len())
        .map_err(|e| CliError::Io(e.to_string()))?;
    for b in &view.branches {
        writeln!(
            out,
            "  {} volume={} base={} intent={:?} frozen={} tainted={}",
            b.id, b.volume, b.base, b.intent, b.frozen, b.tainted
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    }

    writeln!(
        out,
        "Trusted override keys ({}):",
        view.trusted_override_pubkeys_hex.len()
    )
    .map_err(|e| CliError::Io(e.to_string()))?;
    for pk in &view.trusted_override_pubkeys_hex {
        writeln!(out, "  {pk}").map_err(|e| CliError::Io(e.to_string()))?;
    }

    Ok(())
}

fn handle_volumes_list<W: Write>(global: &GlobalOpts, out: &mut W) -> Result<(), CliError> {
    let snap = fetch_status_and_policy(&global.socket)?;
    let views = build_volume_views(snap.volumes, &snap.snapshots, snap.policy.as_ref());

    if global.json {
        #[derive(Serialize)]
        struct VolumesOut {
            volumes: Vec<VolumeView>,
        }
        return write_json(out, &VolumesOut { volumes: views });
    }

    if views.is_empty() {
        writeln!(out, "No volumes initialized.").map_err(|e| CliError::Io(e.to_string()))?;
        return Ok(());
    }

    for v in &views {
        writeln!(
            out,
            "{} [mode={} head={} sensitivity={} integrity={} lease={}]",
            v.name,
            fmt_mode(v.mode),
            v.head,
            fmt_sensitivity(v.sensitivity),
            fmt_integrity(v.integrity),
            fmt_lease(&v.lease)
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
        for s in &v.snapshots {
            let head_mark = if s.id == v.head { " (HEAD)" } else { "" };
            let conflict_mark = if s.retained_conflict {
                " [conflict]"
            } else {
                ""
            };
            let parent = s.parent.as_deref().unwrap_or("-");
            writeln!(
                out,
                "  snap {} parent={parent}{head_mark}{conflict_mark}",
                s.id
            )
            .map_err(|e| CliError::Io(e.to_string()))?;
        }
    }
    Ok(())
}

fn handle_volumes_init<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    name: String,
    mode: VolumeMode,
    sensitivity: Sensitivity,
    integrity: Integrity,
) -> Result<(), CliError> {
    let vol = match send_rpc(
        &global.socket,
        &ControlRequest::InitVolume {
            name,
            mode,
            sensitivity,
            integrity,
        },
    )? {
        ControlResult::InitVolume { volume } => volume,
        other => {
            return Err(CliError::Io(format!(
                "unexpected InitVolume response: {other:?}"
            )));
        }
    };

    if global.json {
        #[derive(Serialize)]
        struct InitOut {
            volume: Volume,
            sensitivity: Sensitivity,
            integrity: Integrity,
        }
        return write_json(
            out,
            &InitOut {
                volume: vol,
                sensitivity,
                integrity,
            },
        );
    }

    writeln!(
        out,
        "Initialized volume '{}' (mode={}, head={}, sensitivity={}, integrity={})",
        vol.name,
        fmt_mode(vol.mode),
        vol.head,
        fmt_sensitivity(Some(sensitivity)),
        fmt_integrity(Some(integrity))
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

fn handle_label<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    volume: String,
    sensitivity: Sensitivity,
    integrity: Integrity,
) -> Result<(), CliError> {
    let policy = match send_rpc(
        &global.socket,
        &ControlRequest::SetVolumeLabels {
            name: volume.clone(),
            sensitivity,
            integrity,
        },
    )? {
        ControlResult::HostPolicy { policy } => policy,
        other => {
            return Err(CliError::Io(format!(
                "unexpected SetVolumeLabels response: {other:?}"
            )));
        }
    };

    if global.json {
        #[derive(Serialize)]
        struct LabelOut {
            volume: String,
            sensitivity: Sensitivity,
            integrity: Integrity,
            policy: HostPolicy,
        }
        return write_json(
            out,
            &LabelOut {
                volume,
                sensitivity,
                integrity,
                policy,
            },
        );
    }

    writeln!(
        out,
        "Updated labels on '{}': sensitivity={} integrity={}",
        volume,
        fmt_sensitivity(Some(sensitivity)),
        fmt_integrity(Some(integrity))
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

fn handle_run<R: BufRead, W1: Write, W2: Write>(
    global: &GlobalOpts,
    stdin: &mut R,
    out: &mut W1,
    err_out: &mut W2,
    opts: RunOpts,
) -> Result<(), CliError> {
    let branch_id = opts.branch_id.unwrap_or_else(generate_branch_id);
    validate_id(&branch_id).map_err(CliError::Usage)?;
    let override_grant = match opts.override_path {
        Some(path) => {
            let raw = fs::read_to_string(&path).map_err(|e| {
                CliError::Io(format!("read override grant {}: {e}", path.display()))
            })?;
            let grant: OverrideGrant = serde_json::from_str(&raw).map_err(|e| {
                CliError::Usage(format!("parse override grant {}: {e}", path.display()))
            })?;
            Some(grant)
        }
        None => None,
    };

    let ws_id = opts.workspace_id.unwrap_or_else(|| {
        let candidate = format!("ws-{branch_id}");
        if candidate.len() <= MAX_ID_LEN {
            candidate
        } else {
            candidate[..MAX_ID_LEN].to_string()
        }
    });

    let workspace = WorkspaceReq {
        id: ws_id,
        integrity: opts.integrity,
        egress: opts.egress,
        mounts: vec![MountSpec {
            volume_id: opts.volume.clone(),
            intent: MountIntent::BranchCommit,
            branch_id: Some(branch_id.clone()),
        }],
        secrets: opts.secrets,
    };

    let stream = !global.json;
    let run_req = ControlRequest::RunWorkspace {
        volume: opts.volume.clone(),
        branch_id: branch_id.clone(),
        intent: BranchIntent::Commit,
        workspace: workspace.clone(),
        override_grant: override_grant.clone(),
        rootfs: opts.rootfs,
        egress_allow: opts.egress_allow,
        command: opts.command,
        timeout_secs: opts.timeout_secs.or_else(|| {
            env::var("ALEMBIC_RUN_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|&s| s > 0)
        }),
        stream,
    };

    let mut streamed_any = false;
    let mut streamed_ended_nl = true;
    let mut stream_sanitizer = alembic_vmm::PtySanitizer::new();
    let rpc_res = if stream {
        let resp = call_unix_streaming(&global.socket, &run_req, |chunk| {
            if !chunk.is_empty() {
                streamed_any = true;
                let clean = stream_sanitizer.push(chunk.as_bytes());
                if !clean.is_empty() {
                    streamed_ended_nl = clean.ends_with(b"\n");
                    let _ = out.write_all(&clean);
                    let _ = out.flush();
                }
            }
        })
        .map_err(|e| {
            CliError::Io(format!(
                "connect/call control socket {}: {e}",
                global.socket.display()
            ))
        })?;
        unwrap_response(resp)
    } else {
        send_rpc(&global.socket, &run_req)
    };

    let (exit_code, output, diff) = match rpc_res {
        Ok(ControlResult::RunWorkspace {
            exit_code,
            output,
            diff,
            ..
        }) => (exit_code, output, diff),
        Ok(other) => {
            return Err(CliError::Io(format!(
                "unexpected RunWorkspace response: {other:?}"
            )));
        }
        Err(CliError::Rpc {
            code: ErrorCode::PolicyDenied,
            message,
            spec_hash,
            reasons,
        }) => {
            let reasons = if reasons.is_empty() {
                vec![message.clone()]
            } else {
                reasons
            };

            if global.json {
                #[derive(Serialize)]
                struct DeniedOut {
                    outcome: &'static str,
                    volume: String,
                    branch_id: String,
                    spec_hash: Option<String>,
                    reasons: Vec<String>,
                    message: String,
                }
                write_json(
                    out,
                    &DeniedOut {
                        outcome: "denied",
                        volume: opts.volume,
                        branch_id,
                        spec_hash,
                        reasons,
                        message: message.clone(),
                    },
                )?;
                return Err(CliError::PolicyDeniedPrinted);
            } else {
                writeln!(err_out, "DENIED by Gatekeeper: {message}")
                    .map_err(|e| CliError::Io(e.to_string()))?;
                for r in &reasons {
                    writeln!(err_out, "  - {r}").map_err(|e| CliError::Io(e.to_string()))?;
                }
                if let Some(hash) = &spec_hash {
                    writeln!(err_out, "spec_hash: {hash}")
                        .map_err(|e| CliError::Io(e.to_string()))?;
                }
            }
            return Err(CliError::PolicyDenied(message));
        }
        Err(e) => return Err(e),
    };

    if !global.json {
        if streamed_any {
            if !streamed_ended_nl {
                writeln!(out).map_err(|e| CliError::Io(e.to_string()))?;
            }
        } else if !output.is_empty() {
            let clean = sanitize_for_terminal(&output);
            write!(out, "{clean}").map_err(|e| CliError::Io(e.to_string()))?;
            if !clean.ends_with('\n') {
                writeln!(out).map_err(|e| CliError::Io(e.to_string()))?;
            }
        }
        writeln!(
            out,
            "Workload exited with status {exit_code} on branch '{branch_id}' (volume '{}')",
            opts.volume
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
        writeln!(out, "Outside-in diff ({} entries):", diff.len())
            .map_err(|e| CliError::Io(e.to_string()))?;
        for entry in &diff {
            let clean_entry = sanitize_for_terminal(&entry.to_string());
            writeln!(out, "  {clean_entry}").map_err(|e| CliError::Io(e.to_string()))?;
        }
    }

    let (keep, commit_declassify) = match opts.choice {
        PromptChoice::Yes => (true, opts.declassify),
        PromptChoice::No => (false, false),
        PromptChoice::Ask => {
            let prompt = format!(
                "Keep changes to '{}'? [Keep (k) / declassify / Discard (d)]: ",
                opts.volume
            );
            if global.json {
                write!(err_out, "{prompt}").map_err(|e| CliError::Io(e.to_string()))?;
                err_out.flush().map_err(|e| CliError::Io(e.to_string()))?;
            } else {
                write!(out, "{prompt}").map_err(|e| CliError::Io(e.to_string()))?;
                out.flush().map_err(|e| CliError::Io(e.to_string()))?;
            }
            let mut line = String::new();
            let n = stdin
                .read_line(&mut line)
                .map_err(|e| CliError::Io(format!("read prompt response: {e}")))?;
            if n == 0 {
                (false, false)
            } else {
                match line.trim().to_ascii_lowercase().as_str() {
                    "k" | "keep" | "y" | "yes" => (true, opts.declassify),
                    "declassify" => (true, true),
                    _ => (false, false),
                }
            }
        }
    };

    #[derive(Serialize)]
    struct RunJsonOut {
        outcome: &'static str,
        volume: String,
        branch_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        snapshot: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tainted: Option<bool>,
        declassified: bool,
        exit_code: i32,
        output: String,
        diff: Vec<DiffEntry>,
    }

    if keep {
        let (snapshot, tainted) = match send_rpc(
            &global.socket,
            &ControlRequest::CommitBranch {
                volume: opts.volume.clone(),
                branch_id: branch_id.clone(),
                declassify: commit_declassify,
            },
        ) {
            Ok(ControlResult::CommitBranch {
                snapshot, tainted, ..
            }) => (snapshot, tainted),
            Ok(other) => {
                return Err(CliError::Io(format!(
                    "unexpected CommitBranch response: {other:?} (branch '{branch_id}' may still exist; run `alembicctl discard {branch_id}` to clean up)"
                )));
            }
            Err(CliError::Rpc {
                code,
                message,
                spec_hash,
                reasons,
            }) => {
                return Err(CliError::Rpc {
                    code,
                    message: format!(
                        "{message} (branch '{branch_id}' may still exist; inspect with `alembicctl status` or discard with `alembicctl discard {branch_id}`)"
                    ),
                    spec_hash,
                    reasons,
                });
            }
            Err(CliError::Io(msg)) => {
                return Err(CliError::Io(format!(
                    "{msg} (branch '{branch_id}' may still exist; inspect with `alembicctl status` or discard with `alembicctl discard {branch_id}`)"
                )));
            }
            Err(other) => return Err(other),
        };

        if global.json {
            return write_json(
                out,
                &RunJsonOut {
                    outcome: "committed",
                    volume: opts.volume,
                    branch_id,
                    snapshot: Some(snapshot),
                    tainted: Some(tainted),
                    declassified: commit_declassify && !tainted,
                    exit_code,
                    output,
                    diff,
                },
            );
        }

        if tainted {
            writeln!(
                out,
                "Committed snapshot '{snapshot}' (taint preserved: volume '{}' marked integrity=untrusted)",
                opts.volume
            )
            .map_err(|e| CliError::Io(e.to_string()))
        } else if commit_declassify {
            writeln!(
                out,
                "Committed snapshot '{snapshot}' (declassified by operator: volume '{}' kept existing integrity)",
                opts.volume
            )
            .map_err(|e| CliError::Io(e.to_string()))
        } else {
            writeln!(
                out,
                "Committed snapshot '{snapshot}' (volume '{}' integrity preserved)",
                opts.volume
            )
            .map_err(|e| CliError::Io(e.to_string()))
        }
    } else {
        match send_rpc(
            &global.socket,
            &ControlRequest::DiscardBranch {
                branch_id: branch_id.clone(),
            },
        )? {
            ControlResult::DiscardBranch { .. } => {}
            other => {
                return Err(CliError::Io(format!(
                    "unexpected DiscardBranch response: {other:?}"
                )));
            }
        }

        if global.json {
            return write_json(
                out,
                &RunJsonOut {
                    outcome: "discarded",
                    volume: opts.volume,
                    branch_id,
                    snapshot: None,
                    tainted: None,
                    declassified: false,
                    exit_code,
                    output,
                    diff,
                },
            );
        }

        writeln!(
            out,
            "Discarded branch '{branch_id}' on volume '{}' (zero drift)",
            opts.volume
        )
        .map_err(|e| CliError::Io(e.to_string()))
    }
}

fn handle_diff<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    branch_id: String,
) -> Result<(), CliError> {
    let (volume, entries, patch, truncated) = match send_rpc(
        &global.socket,
        &ControlRequest::DiffBranchPatch {
            branch_id: branch_id.clone(),
        },
    )? {
        ControlResult::DiffBranchPatch {
            volume,
            entries,
            patch,
            truncated,
            ..
        } => (volume, entries, patch, truncated),
        other => {
            return Err(CliError::Io(format!(
                "unexpected DiffBranchPatch response: {other:?}"
            )));
        }
    };
    if global.json {
        #[derive(Serialize)]
        struct DiffOut {
            volume: String,
            branch_id: String,
            entries: Vec<DiffEntry>,
            patch: String,
            truncated: bool,
        }
        return write_json(
            out,
            &DiffOut {
                volume,
                branch_id,
                entries,
                patch,
                truncated,
            },
        );
    }
    if entries.is_empty() {
        return writeln!(out, "No changes.").map_err(|e| CliError::Io(e.to_string()));
    }
    if !patch.is_empty() {
        let clean = sanitize_for_terminal(&patch);
        out.write_all(clean.as_bytes())
            .map_err(|e| CliError::Io(e.to_string()))?;
        if !clean.ends_with('\n') {
            writeln!(out).map_err(|e| CliError::Io(e.to_string()))?;
        }
    }
    if truncated {
        writeln!(out, "(diff truncated)").map_err(|e| CliError::Io(e.to_string()))?;
    }
    Ok(())
}

fn read_secret_bytes<R: BufRead>(
    stdin: &mut R,
    value_file: Option<&Path>,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut buf = Zeroizing::new(Vec::new());
    if let Some(path) = value_file {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(path)
            .map_err(|e| CliError::Io(format!("open secret value file {}: {e}", path.display())))?;
        if !f
            .metadata()
            .map_err(|e| CliError::Io(e.to_string()))?
            .file_type()
            .is_file()
        {
            return Err(CliError::Usage(format!(
                "secret value file {} must be a regular file",
                path.display()
            )));
        }
        f.take((MAX_SECRET_VALUE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| CliError::Io(format!("read secret value file: {e}")))?;
        if buf.len() > MAX_SECRET_VALUE_BYTES {
            return Err(CliError::Usage(format!(
                "secret value exceeds {MAX_SECRET_VALUE_BYTES} byte limit"
            )));
        }
    } else {
        stdin
            .take((MAX_SECRET_VALUE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| CliError::Io(format!("read secret value from stdin: {e}")))?;
        if buf.len() > MAX_SECRET_VALUE_BYTES {
            return Err(CliError::Usage(format!(
                "secret value exceeds {MAX_SECRET_VALUE_BYTES} byte limit"
            )));
        }
        if buf.ends_with(b"\r\n") {
            let new_len = buf.len() - 2;
            buf.truncate(new_len);
        } else if buf.ends_with(b"\n") {
            let new_len = buf.len() - 1;
            buf.truncate(new_len);
        }
    }
    Ok(buf)
}

fn handle_secret_list<W: Write>(global: &GlobalOpts, out: &mut W) -> Result<(), CliError> {
    let secrets = match send_rpc(&global.socket, &ControlRequest::SecretList {})? {
        ControlResult::SecretList { secrets } => secrets,
        other => {
            return Err(CliError::Io(format!(
                "unexpected SecretList response: {other:?}"
            )));
        }
    };
    if global.json {
        return write_json(out, &secrets);
    }
    if secrets.is_empty() {
        return writeln!(out, "No secrets stored.").map_err(|e| CliError::Io(e.to_string()));
    }
    for s in &secrets {
        writeln!(out, "{} consumer={}", s.id, s.consumer_id)
            .map_err(|e| CliError::Io(e.to_string()))?;
    }
    Ok(())
}

fn handle_secret_set<R: BufRead, W: Write>(
    global: &GlobalOpts,
    stdin: &mut R,
    out: &mut W,
    id: String,
    consumer_id: String,
    value_file: Option<PathBuf>,
) -> Result<(), CliError> {
    let raw = read_secret_bytes(stdin, value_file.as_deref())?;
    let value_hex = Zeroizing::new(encode_hex(&raw));
    let secret: SecretSummary = match send_rpc(
        &global.socket,
        &ControlRequest::SecretSet {
            id,
            consumer_id,
            value_hex: value_hex.to_string(),
        },
    )? {
        ControlResult::SecretSet { secret } => secret,
        other => {
            return Err(CliError::Io(format!(
                "unexpected SecretSet response: {other:?}"
            )));
        }
    };
    if global.json {
        return write_json(out, &secret);
    }
    writeln!(
        out,
        "Stored secret '{}' for consumer '{}'",
        secret.id, secret.consumer_id
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

fn handle_secret_rm<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    id: String,
) -> Result<(), CliError> {
    let removed = match send_rpc(
        &global.socket,
        &ControlRequest::SecretRemove { id: id.clone() },
    )? {
        ControlResult::SecretRemove { removed, .. } => removed,
        other => {
            return Err(CliError::Io(format!(
                "unexpected SecretRemove response: {other:?}"
            )));
        }
    };
    if global.json {
        #[derive(Serialize)]
        struct RmOut {
            id: String,
            removed: bool,
        }
        return write_json(out, &RmOut { id, removed });
    }
    if removed {
        writeln!(out, "Removed secret '{id}'").map_err(|e| CliError::Io(e.to_string()))
    } else {
        writeln!(out, "Secret '{id}' not found").map_err(|e| CliError::Io(e.to_string()))
    }
}

fn handle_discard<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    branch_id: String,
) -> Result<(), CliError> {
    match send_rpc(
        &global.socket,
        &ControlRequest::DiscardBranch {
            branch_id: branch_id.clone(),
        },
    )? {
        ControlResult::DiscardBranch { .. } => {}
        other => {
            return Err(CliError::Io(format!(
                "unexpected DiscardBranch response: {other:?}"
            )));
        }
    }

    if global.json {
        #[derive(Serialize)]
        struct DiscardOut {
            outcome: &'static str,
            branch_id: String,
        }
        return write_json(
            out,
            &DiscardOut {
                outcome: "discarded",
                branch_id,
            },
        );
    }

    writeln!(out, "Discarded branch '{branch_id}'").map_err(|e| CliError::Io(e.to_string()))
}

fn handle_image_pull<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    image_ref: String,
    alias: Option<String>,
) -> Result<(), CliError> {
    let alias = alias.unwrap_or_else(|| default_image_alias(&image_ref));
    let image = match send_rpc(
        &global.socket,
        &ControlRequest::ImagePull { alias, image_ref },
    )? {
        ControlResult::ImagePull { image } => image,
        other => {
            return Err(CliError::Io(format!(
                "unexpected ImagePull response: {other:?}"
            )));
        }
    };
    if global.json {
        return write_json(out, &image);
    }
    writeln!(
        out,
        "Pulled '{}' -> {} (snapshot={}, layers={}, reused={})",
        image.alias,
        image.image_ref,
        image.snapshot_id,
        image.layer_digests.len(),
        image.cached_layers_reused
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

fn handle_image_ls<W: Write>(global: &GlobalOpts, out: &mut W) -> Result<(), CliError> {
    let images = match send_rpc(&global.socket, &ControlRequest::ImageList {})? {
        ControlResult::ImageList { images } => images,
        other => {
            return Err(CliError::Io(format!(
                "unexpected ImageList response: {other:?}"
            )));
        }
    };
    if global.json {
        return write_json(out, &images);
    }
    if images.is_empty() {
        return writeln!(out, "No cached OCI images.").map_err(|e| CliError::Io(e.to_string()));
    }
    for img in &images {
        writeln!(
            out,
            "{} ref={} snapshot={} layers={}",
            img.alias,
            img.image_ref,
            img.snapshot_id,
            img.layer_digests.len()
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    }
    Ok(())
}

fn handle_image_rm<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    alias: String,
) -> Result<(), CliError> {
    let (removed_alias, removed, pruned_snapshots) =
        match send_rpc(&global.socket, &ControlRequest::ImageRemove { alias })? {
            ControlResult::ImageRemove {
                alias,
                removed,
                pruned_snapshots,
            } => (alias, removed, pruned_snapshots),
            other => {
                return Err(CliError::Io(format!(
                    "unexpected ImageRemove response: {other:?}"
                )));
            }
        };
    if global.json {
        #[derive(Serialize)]
        struct RemoveOut {
            alias: String,
            removed: bool,
            pruned_snapshots: Vec<String>,
        }
        return write_json(
            out,
            &RemoveOut {
                alias: removed_alias,
                removed,
                pruned_snapshots,
            },
        );
    }
    if removed {
        writeln!(
            out,
            "Removed '{removed_alias}' (pruned {} snapshot(s))",
            pruned_snapshots.len()
        )
    } else {
        writeln!(out, "Image '{removed_alias}' not found.")
    }
    .map_err(|e| CliError::Io(e.to_string()))
}

fn handle_rewind<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    volume: String,
    snapshot: String,
) -> Result<(), CliError> {
    let updated = match send_rpc(
        &global.socket,
        &ControlRequest::RewindVolume { volume, snapshot },
    )? {
        ControlResult::RewindVolume { volume } => volume,
        other => {
            return Err(CliError::Io(format!(
                "unexpected RewindVolume response: {other:?}"
            )));
        }
    };

    if global.json {
        #[derive(Serialize)]
        struct RewindOut {
            volume: Volume,
        }
        return write_json(out, &RewindOut { volume: updated });
    }

    writeln!(
        out,
        "Rewound volume '{}' HEAD to '{}'",
        updated.name, updated.head
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

fn handle_override_sign<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    opts: OverrideSignOpts,
) -> Result<(), CliError> {
    if opts.spec_hash.len() != 64
        || !opts
            .spec_hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CliError::Usage(
            "--spec-hash must be 64 lowercase hex characters".into(),
        ));
    }

    let sk = load_signing_key_file(&opts.signing_key_file)?;
    let expires_at = current_epoch_s().saturating_add(opts.expires_in);
    let grant = sign_override_grant(
        OverrideGrant {
            spec_hash: opts.spec_hash,
            target_egress: opts.egress,
            expires_at,
            reason: opts.reason,
            principal: opts.principal,
            signer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        },
        &sk,
    );

    if let Some(dest) = opts.out_path {
        let mut payload = serde_json::to_vec_pretty(&grant)
            .map_err(|e| CliError::Io(format!("serialize grant: {e}")))?;
        payload.push(b'\n');
        atomic_write_bytes(&dest, &payload)
            .map_err(|e| CliError::Io(format!("write override grant {}: {e}", dest.display())))?;

        if global.json {
            #[derive(Serialize)]
            struct SignOut {
                grant: OverrideGrant,
                out_path: String,
            }
            return write_json(
                out,
                &SignOut {
                    grant,
                    out_path: dest.display().to_string(),
                },
            );
        }

        return writeln!(
            out,
            "Signed override grant -> {} (signer={}, expires_at={})",
            dest.display(),
            grant.signer_pubkey_hex,
            grant.expires_at
        )
        .map_err(|e| CliError::Io(e.to_string()));
    }

    write_json(out, &grant)
}

fn handle_override_trust_key<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    pubkey_hex: Option<String>,
    signing_key_file: Option<PathBuf>,
) -> Result<(), CliError> {
    let pubkey_hex = match (pubkey_hex, signing_key_file) {
        (Some(hex), None) => hex,
        (None, Some(path)) => {
            let sk = load_signing_key_file(&path)?;
            let vk = SigningKey::from_bytes(&sk).verifying_key();
            encode_hex(&vk.to_bytes())
        }
        _ => {
            return Err(CliError::Usage(
                "override trust-key requires exactly one of --pubkey-hex or --signing-key-file"
                    .into(),
            ));
        }
    };

    let policy = match send_rpc(
        &global.socket,
        &ControlRequest::AddOverrideKey {
            pubkey_hex: pubkey_hex.clone(),
        },
    )? {
        ControlResult::HostPolicy { policy } => policy,
        other => {
            return Err(CliError::Io(format!(
                "unexpected AddOverrideKey response: {other:?}"
            )));
        }
    };

    if global.json {
        #[derive(Serialize)]
        struct TrustKeyOut {
            pubkey_hex: String,
            trusted_override_pubkeys_hex: Vec<String>,
        }
        return write_json(
            out,
            &TrustKeyOut {
                pubkey_hex,
                trusted_override_pubkeys_hex: policy.trusted_override_pubkeys_hex,
            },
        );
    }

    writeln!(
        out,
        "Trusted override verifying key {} (total trusted: {})",
        pubkey_hex,
        policy.trusted_override_pubkeys_hex.len()
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

/// Launch an interactive Planner Box session streaming `stdin_reader` directly to the guest PTY.
pub fn run_agent_with_stdin<R: Read + Send + 'static, W1: Write, W2: Write>(
    global: &GlobalOpts,
    stdin_reader: R,
    stdout: &mut W1,
    stderr: &mut W2,
    opts: AgentOpts,
) -> Result<(), CliError> {
    run_agent_inner(global, stdin_reader, None, stdout, stderr, opts)
}

/// Launch an interactive Planner Box session, enabling host raw-mode `termios` and `SIGWINCH`
/// window-size forwarding when stdin is a real TTY and `--json` is not set.
pub fn run_agent_interactive<R: Read + Send + 'static, W1: Write, W2: Write>(
    global: &GlobalOpts,
    stdin_reader: R,
    stdout: &mut W1,
    stderr: &mut W2,
    opts: AgentOpts,
) -> Result<(), CliError> {
    let (_raw_guard, _winch_guard, resize_rx) = if !global.json && tty::is_stdin_tty() {
        let raw_guard = tty::RawModeGuard::enter().ok();
        let initial = tty::current_winsize();
        let (tx, rx) = mpsc::channel();
        if let Some(sz) = initial {
            let _ = tx.send(sz);
        }
        let watcher = tty::SigwinchWatcher::start(tx, initial).ok();
        (raw_guard, watcher, Some(rx))
    } else {
        (None, None, None)
    };
    let res = run_agent_inner(global, stdin_reader, resize_rx, stdout, stderr, opts);
    if !global.json {
        // Restore safe host terminal state even if the session returned an error.
        let _ = stdout.write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l\x1b[?2004l");
        let _ = stdout.flush();
    }
    res
}

fn run_agent_inner<R: Read + Send + 'static, W1: Write, W2: Write>(
    global: &GlobalOpts,
    stdin_reader: R,
    resize_rx: Option<mpsc::Receiver<(u16, u16)>>,
    stdout: &mut W1,
    stderr: &mut W2,
    opts: AgentOpts,
) -> Result<(), CliError> {
    let req = ControlRequest::StartAgentSession {
        volumes: opts.volumes,
        rootfs: opts.rootfs,
        egress: opts.egress,
        command: opts.command,
        ttl_secs: opts.ttl_secs,
    };
    let resp =
        call_unix_agent_with_resize(&global.socket, &req, stdin_reader, resize_rx, |bytes| {
            if global.json {
                stderr.write_all(bytes)?;
                stderr.flush()
            } else {
                stdout.write_all(bytes)?;
                stdout.flush()
            }
        })
        .map_err(|e| CliError::Io(format!("connect {}: {e}", global.socket.display())))?;

    match unwrap_response(resp)? {
        ControlResult::AgentSession {
            session_id,
            exit_code,
            timed_out,
        } => {
            if global.json {
                #[derive(Serialize)]
                struct AgentOut {
                    session_id: String,
                    exit_code: i32,
                    timed_out: bool,
                }
                write_json(
                    stdout,
                    &AgentOut {
                        session_id: session_id.clone(),
                        exit_code,
                        timed_out,
                    },
                )?;
            } else {
                // Restore safe host terminal state (reset SGR, show cursor, leave alt-screen & bracketed paste).
                let _ = stdout.write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l\x1b[?2004l");
                let _ = stdout.flush();
                if timed_out {
                    writeln!(stderr, "alembicctl: agent session {session_id} timed out")
                        .map_err(|e| CliError::Io(e.to_string()))?;
                }
            }
            if exit_code != 0 {
                return Err(CliError::AgentExited {
                    session_id,
                    exit_code,
                });
            }
            Ok(())
        }
        other => Err(CliError::Io(format!(
            "unexpected StartAgentSession response: {other:?}"
        ))),
    }
}

fn handle_commit<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    volume: String,
    branch_id: String,
    declassify: bool,
) -> Result<(), CliError> {
    match send_rpc(
        &global.socket,
        &ControlRequest::CommitBranch {
            volume: volume.clone(),
            branch_id: branch_id.clone(),
            declassify,
        },
    )? {
        ControlResult::CommitBranch {
            volume,
            branch_id,
            snapshot,
            tainted,
        } => {
            if global.json {
                #[derive(Serialize)]
                struct CommitOut {
                    volume: String,
                    branch_id: String,
                    snapshot: String,
                    tainted: bool,
                    declassified: bool,
                }
                return write_json(
                    out,
                    &CommitOut {
                        volume,
                        branch_id,
                        snapshot,
                        tainted,
                        declassified: declassify,
                    },
                );
            }
            writeln!(
                out,
                "Committed branch '{branch_id}' on '{volume}' -> snapshot '{snapshot}' (tainted={tainted})"
            )
            .map_err(|e| CliError::Io(e.to_string()))
        }
        other => Err(CliError::Io(format!(
            "unexpected CommitBranch response: {other:?}"
        ))),
    }
}

/// Parse and execute an `alembicctl` invocation using caller-provided I/O (delegating VM execution to `alembicd`).
pub fn execute<R: BufRead, W1: Write, W2: Write>(
    args: &[String],
    stdin: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), CliError> {
    let parsed = parse_cli(args)?;
    match parsed.command {
        Command::Help => stdout
            .write_all(usage_text().as_bytes())
            .map_err(|e| CliError::Io(e.to_string())),
        Command::Status => handle_status(&parsed.global, stdout),
        Command::VolumesList => handle_volumes_list(&parsed.global, stdout),
        Command::VolumesInit {
            name,
            mode,
            sensitivity,
            integrity,
        } => handle_volumes_init(&parsed.global, stdout, name, mode, sensitivity, integrity),
        Command::VolumesImport(opts) => handle_volumes_import(&parsed.global, stdout, opts),
        Command::VolumesExport {
            volume,
            dest_dir,
            snapshot,
        } => handle_volumes_export(&parsed.global, stdout, volume, dest_dir, snapshot),
        Command::Diff { branch_id } => handle_diff(&parsed.global, stdout, branch_id),
        Command::Commit {
            volume,
            branch_id,
            declassify,
        } => handle_commit(&parsed.global, stdout, volume, branch_id, declassify),
        Command::SecretList => handle_secret_list(&parsed.global, stdout),
        Command::SecretSet {
            id,
            consumer_id,
            value_file,
        } => handle_secret_set(&parsed.global, stdin, stdout, id, consumer_id, value_file),
        Command::SecretRemove { id } => handle_secret_rm(&parsed.global, stdout, id),
        Command::Label {
            volume,
            sensitivity,
            integrity,
        } => handle_label(&parsed.global, stdout, volume, sensitivity, integrity),
        Command::Run(opts) => handle_run(&parsed.global, stdin, stdout, stderr, opts),
        Command::Rewind { volume, snapshot } => {
            handle_rewind(&parsed.global, stdout, volume, snapshot)
        }
        Command::Discard { branch_id } => handle_discard(&parsed.global, stdout, branch_id),
        Command::ImagePull { image_ref, alias } => {
            handle_image_pull(&parsed.global, stdout, image_ref, alias)
        }
        Command::ImageList => handle_image_ls(&parsed.global, stdout),
        Command::ImageRemove { alias } => handle_image_rm(&parsed.global, stdout, alias),
        Command::Agent(opts) => {
            let mut input_buf = Vec::new();
            stdin
                .read_to_end(&mut input_buf)
                .map_err(|e| CliError::Io(e.to_string()))?;
            run_agent_with_stdin(
                &parsed.global,
                io::Cursor::new(input_buf),
                stdout,
                stderr,
                opts,
            )
        }
        Command::OverrideSign(opts) => handle_override_sign(&parsed.global, stdout, opts),
        Command::OverrideTrustKey {
            pubkey_hex,
            signing_key_file,
        } => handle_override_trust_key(&parsed.global, stdout, pubkey_hex, signing_key_file),
    }
}
