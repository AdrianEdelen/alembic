//! Bounded line framing and streaming handlers (import, export, interactive agent sessions).

#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use alembic_gatekeeper::persist::{decode_hex_vec, encode_hex};
use alembic_gatekeeper::{
    EgressClass, HostPolicyError, Integrity, MountIntent, MountSpec, Sensitivity, SessionGrant,
    WorkspaceReq, admit_workspace_with_keys, validate_id,
};
use serde::Serialize;
use state_btrfs::{
    CoWDriver, ExportEvent, ImportStagingWriter, StateError, TransferLimits, walk_export_tree,
};

use crate::handlers::{ControlServer, map_policy_err, map_state_err};
use crate::session::{Backend, assemble_authoritative_spec, current_epoch_s};
use crate::transport::serve_unix_listener_for_agent_session;
use crate::wire::{
    AgentFrame, AgentIoEvent, AgentSessionRequest, ControlResponse, ControlResult,
    DEFAULT_AGENT_TTL_SECS, ErrorCode, ImportFrame, MAX_AGENT_TTL_SECS, MAX_REQUEST_BYTES,
    STREAM_IO_TIMEOUT, SpawnPlannerListenerFn,
};

static AGENT_SESSION_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) enum ReadFrame {
    Eof,
    Line(Vec<u8>),
    TooLarge,
}

/// Read a single newline-delimited frame without buffering more than `max_bytes` in memory.
pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<ReadFrame> {
    let mut buf = Vec::new();
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return if buf.is_empty() {
                Ok(ReadFrame::Eof)
            } else {
                Ok(ReadFrame::Line(buf))
            };
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > max_bytes {
                reader.consume(pos + 1);
                return Ok(ReadFrame::TooLarge);
            }
            buf.extend_from_slice(&chunk[..pos]);
            reader.consume(pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(ReadFrame::Line(buf));
        }
        let n = chunk.len();
        if buf.len() + n > max_bytes {
            reader.consume(n);
            return Ok(ReadFrame::TooLarge);
        }
        buf.extend_from_slice(chunk);
        reader.consume(n);
    }
}

pub(crate) fn write_response<W: Write>(writer: &mut W, resp: &ControlResponse) -> io::Result<()> {
    write_json_line(writer, resp)
}

pub(crate) fn write_json_line<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    let mut payload = serde_json::to_vec(value).map_err(io::Error::other)?;
    payload.push(b'\n');
    writer.write_all(&payload)?;
    writer.flush()
}

struct StagingAbortGuard<'a, D: CoWDriver> {
    backend: &'a Mutex<Backend<D>>,
    staging_path: Option<PathBuf>,
}

impl<D: CoWDriver> StagingAbortGuard<'_, D> {
    fn disarm(&mut self) -> Option<PathBuf> {
        self.staging_path.take()
    }
}

impl<D: CoWDriver> Drop for StagingAbortGuard<'_, D> {
    fn drop(&mut self) {
        if let Some(path) = self.staging_path.take()
            && let Ok(guard) = self.backend.lock()
        {
            let _ = guard.state.abort_import_staging(&path);
        }
    }
}

pub(crate) fn handle_streamed_import<D: CoWDriver, R: BufRead, W: Write>(
    server: &ControlServer<D>,
    reader: &mut R,
    writer: &mut W,
    volume: String,
    max_bytes: Option<u64>,
    max_entries: Option<usize>,
) -> io::Result<()> {
    let (staging_path, limits) = {
        let Ok(mut guard) = server.backend.lock() else {
            let resp = ControlResponse::err(ErrorCode::Internal, "control backend lock poisoned");
            return write_response(writer, &resp);
        };
        let ceiling = guard.state.import_limits();
        let req_limits = TransferLimits {
            max_bytes: max_bytes.unwrap_or(ceiling.max_bytes),
            max_entries: max_entries.unwrap_or(ceiling.max_entries),
        }
        .clamp_to(ceiling);
        match guard.state.prepare_import_staging(&volume) {
            Ok(path) => (path, req_limits),
            Err(e) => {
                let resp = map_state_err(e);
                return write_response(writer, &resp);
            }
        }
    };

    let mut abort_guard = StagingAbortGuard {
        backend: &server.backend,
        staging_path: Some(staging_path.clone()),
    };

    let mut stager = match ImportStagingWriter::new(staging_path, limits) {
        Ok(s) => s,
        Err(e) => {
            let resp = ControlResponse::err(
                ErrorCode::StateError,
                format!("initialize import staging: {e}"),
            );
            return write_response(writer, &resp);
        }
    };

    write_response(writer, &ControlResponse::Ready {})?;

    loop {
        let line = match read_bounded_line(reader, MAX_REQUEST_BYTES)? {
            ReadFrame::Eof => return Ok(()),
            ReadFrame::TooLarge => {
                let resp = ControlResponse::err(
                    ErrorCode::RequestTooLarge,
                    format!("import frame exceeds {MAX_REQUEST_BYTES} byte limit"),
                );
                return write_response(writer, &resp);
            }
            ReadFrame::Line(line) => line,
        };
        let frame: ImportFrame = match serde_json::from_slice(&line) {
            Ok(f) => f,
            Err(err) => {
                let resp = ControlResponse::err(
                    ErrorCode::InvalidJson,
                    format!("invalid import frame: {err}"),
                );
                return write_response(writer, &resp);
            }
        };
        match frame {
            ImportFrame::Dir { path, mode } => {
                if let Err(err) = stager.add_dir(&path, mode) {
                    let resp = ControlResponse::err(ErrorCode::PolicyDenied, err.to_string());
                    return write_response(writer, &resp);
                }
            }
            ImportFrame::FileBegin { path, mode, size } => {
                if let Err(err) = stager.begin_file(&path, mode, size) {
                    let resp = ControlResponse::err(ErrorCode::PolicyDenied, err.to_string());
                    return write_response(writer, &resp);
                }
            }
            ImportFrame::FileChunk { data_hex } => {
                let bytes = match decode_hex_vec(&data_hex) {
                    Ok(b) => b,
                    Err(msg) => {
                        let resp = ControlResponse::err(ErrorCode::InvalidJson, msg);
                        return write_response(writer, &resp);
                    }
                };
                if let Err(err) = stager.write_file_chunk(&bytes) {
                    let resp = ControlResponse::err(ErrorCode::PolicyDenied, err.to_string());
                    return write_response(writer, &resp);
                }
            }
            ImportFrame::FileEnd {} => {
                if let Err(err) = stager.end_file() {
                    let resp = ControlResponse::err(ErrorCode::PolicyDenied, err.to_string());
                    return write_response(writer, &resp);
                }
            }
            ImportFrame::Symlink { path, target } => {
                if let Err(err) = stager.add_symlink(&path, &target) {
                    let resp = ControlResponse::err(ErrorCode::PolicyDenied, err.to_string());
                    return write_response(writer, &resp);
                }
            }
            ImportFrame::Abort { reason } => {
                let resp = ControlResponse::err(
                    ErrorCode::InvalidJson,
                    format!("import aborted by client: {reason}"),
                );
                return write_response(writer, &resp);
            }
            ImportFrame::Finish {} => {
                let (entries, bytes) = match stager.finish() {
                    Ok(v) => v,
                    Err(err) => {
                        let resp = ControlResponse::err(ErrorCode::PolicyDenied, err.to_string());
                        return write_response(writer, &resp);
                    }
                };
                let Some(path) = abort_guard.disarm() else {
                    let resp = ControlResponse::err(
                        ErrorCode::Internal,
                        "import staging path missing at commit",
                    );
                    return write_response(writer, &resp);
                };
                let Ok(mut guard) = server.backend.lock() else {
                    let resp =
                        ControlResponse::err(ErrorCode::Internal, "control backend lock poisoned");
                    return write_response(writer, &resp);
                };
                let resp = match guard.state.commit_import_staging(&volume, &path) {
                    Ok(snapshot) => ControlResponse::ok(ControlResult::ImportVolume {
                        volume,
                        snapshot,
                        entries,
                        bytes,
                    }),
                    Err(e) => map_state_err(e),
                };
                return write_response(writer, &resp);
            }
        }
    }
}

enum ExportWalkErr {
    Io(io::Error),
    Policy(String),
}

impl From<io::Error> for ExportWalkErr {
    fn from(err: io::Error) -> Self {
        if matches!(
            err.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
        ) {
            Self::Policy(err.to_string())
        } else {
            Self::Io(err)
        }
    }
}

pub(crate) fn handle_streamed_export<D: CoWDriver, W: Write>(
    server: &ControlServer<D>,
    writer: &mut W,
    volume: String,
    snapshot: Option<String>,
) -> io::Result<()> {
    let (snap_id, snap_path, limits) = {
        let Ok(mut guard) = server.backend.lock() else {
            let resp = ControlResponse::err(ErrorCode::Internal, "control backend lock poisoned");
            return write_response(writer, &resp);
        };
        let limits = guard.state.import_limits();
        match guard
            .state
            .resolve_export_snapshot(&volume, snapshot.as_deref())
        {
            Ok((id, path)) => (id, path, limits),
            Err(e) => {
                let resp = map_state_err(e);
                return write_response(writer, &resp);
            }
        }
    };

    match walk_export_tree(&snap_path, limits, |ev| -> Result<(), ExportWalkErr> {
        let frame = match ev {
            ExportEvent::Dir { path, mode } => ControlResponse::ExportDir { path, mode },
            ExportEvent::FileBegin { path, mode, size } => {
                ControlResponse::ExportFileBegin { path, mode, size }
            }
            ExportEvent::FileChunk(bytes) => ControlResponse::ExportFileChunk {
                data_hex: encode_hex(&bytes),
            },
            ExportEvent::FileEnd => ControlResponse::ExportFileEnd {},
            ExportEvent::Symlink { path, target } => {
                ControlResponse::ExportSymlink { path, target }
            }
        };
        write_response(writer, &frame).map_err(ExportWalkErr::Io)
    }) {
        Ok((entries, bytes)) => write_response(
            writer,
            &ControlResponse::ok(ControlResult::ExportVolume {
                volume,
                snapshot: snap_id,
                entries,
                bytes,
            }),
        ),
        Err(ExportWalkErr::Policy(msg)) => {
            write_response(writer, &ControlResponse::err(ErrorCode::PolicyDenied, msg))
        }
        Err(ExportWalkErr::Io(err)) => Err(err),
    }
}

struct AgentSessionGuard<'a, D: CoWDriver> {
    server: &'a ControlServer<D>,
    session_id: String,
}

impl<D: CoWDriver> Drop for AgentSessionGuard<'_, D> {
    fn drop(&mut self) {
        self.server.revoke_agent_session(&self.session_id);
    }
}

pub(crate) struct StartAgentArgs {
    pub(crate) volumes: Vec<String>,
    pub(crate) rootfs: String,
    pub(crate) egress: EgressClass,
    pub(crate) command: Vec<String>,
    pub(crate) ttl_secs: Option<u64>,
}

pub(crate) fn handle_start_agent_session<D: CoWDriver + Send + 'static, R: BufRead + Send>(
    server: &ControlServer<D>,
    server_arc: Option<&Arc<ControlServer<D>>>,
    reader: &mut R,
    raw_stream: &UnixStream,
    writer: &mut UnixStream,
    args: StartAgentArgs,
) -> io::Result<()> {
    let Some(agent_executor) = server.agent_executor.as_deref() else {
        return write_response(
            writer,
            &ControlResponse::err(
                ErrorCode::Internal,
                "control server has no AgentSessionExecutor configured",
            ),
        );
    };
    let Some(srv_arc) = server_arc else {
        return write_response(
            writer,
            &ControlResponse::err(
                ErrorCode::Internal,
                "StartAgentSession requires serve_unix_listener_while server handle",
            ),
        );
    };
    if args.volumes.is_empty() {
        return write_response(
            writer,
            &ControlResponse::err(
                ErrorCode::InvalidJson,
                "StartAgentSession requires at least one --volume",
            ),
        );
    }
    if let Err(detail) = validate_id(&args.rootfs) {
        return write_response(
            writer,
            &ControlResponse::err(
                ErrorCode::PolicyDenied,
                format!(
                    "rootfs {:?} must be a registered alias: {detail}",
                    args.rootfs
                ),
            ),
        );
    }
    let allowed_egress_policy = match &args.egress {
        EgressClass::None => None,
        EgressClass::Restricted { policy_id } => {
            if let Err(detail) = validate_id(policy_id) {
                return write_response(
                    writer,
                    &ControlResponse::err(
                        ErrorCode::PolicyDenied,
                        format!("invalid egress policy_id {policy_id:?}: {detail}"),
                    ),
                );
            }
            Some(policy_id.clone())
        }
        EgressClass::Unrestricted => {
            return write_response(
                writer,
                &ControlResponse::err(
                    ErrorCode::PolicyDenied,
                    "unrestricted egress is forbidden for Planner Box sessions",
                ),
            );
        }
    };

    let seq = AGENT_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    let session_id = format!("agent-{}-{seq}", std::process::id());
    let ttl = Duration::from_secs(
        args.ttl_secs
            .unwrap_or(DEFAULT_AGENT_TTL_SECS)
            .clamp(1, MAX_AGENT_TTL_SECS),
    );

    let mut dedup_vols = Vec::new();
    for v in &args.volumes {
        if let Err(detail) = validate_id(v) {
            return write_response(
                writer,
                &map_policy_err(HostPolicyError::InvalidId {
                    kind: "volume",
                    detail,
                }),
            );
        }
        if !dedup_vols.contains(v) {
            dedup_vols.push(v.clone());
        }
    }

    let grant = SessionGrant {
        session_id: session_id.clone(),
        allowed_egress_policy,
        attached_volumes: dedup_vols.clone(),
        allowed_secrets: Vec::new(),
        is_worker: false,
        expires_at: current_epoch_s().saturating_add(ttl.as_secs()),
    };

    {
        let Ok(mut guard) = server.backend.lock() else {
            return write_response(
                writer,
                &ControlResponse::err(ErrorCode::Internal, "control backend lock poisoned"),
            );
        };
        let status = match guard.state.status() {
            Ok(s) => s,
            Err(e) => return write_response(writer, &map_state_err(e)),
        };
        for vol in &dedup_vols {
            if !status.volumes.iter().any(|v| v.name == *vol) {
                return write_response(
                    writer,
                    &map_state_err(StateError::NotFound(format!("volume {vol}"))),
                );
            }
        }
        if let Err(e) = guard.state.reconcile_policy() {
            return write_response(
                writer,
                &ControlResponse::err(ErrorCode::StateError, e.to_string()),
            );
        }
        let policy = match guard.state.policy() {
            Ok(p) => p,
            Err(e) => return write_response(writer, &map_state_err(e)),
        };
        if args.egress != EgressClass::None {
            let mut any_sens = false;
            let mut any_untr = false;
            for vol in &dedup_vols {
                let vspec = policy.volumes.iter().find(|v| v.id == *vol);
                let sens = vspec.is_none_or(|v| v.sensitivity == Sensitivity::Sensitive);
                let untr = vspec.is_none_or(|v| v.integrity == Integrity::Untrusted);
                if sens && untr {
                    return write_response(
                        writer,
                        &ControlResponse::err(
                            ErrorCode::PolicyDenied,
                            format!(
                                "online Planner Box cannot attach Sensitive+Untrusted volume '{vol}'"
                            ),
                        ),
                    );
                }
                any_sens |= sens;
                any_untr |= untr;
            }
            if any_sens && any_untr {
                return write_response(
                    writer,
                    &ControlResponse::err(
                        ErrorCode::PolicyDenied,
                        "online Planner Box cannot combine Sensitive and Untrusted volumes",
                    ),
                );
            }
        }
        let ws_req = WorkspaceReq {
            id: session_id.clone(),
            integrity: Integrity::Untrusted,
            egress: args.egress.clone(),
            mounts: dedup_vols
                .iter()
                .map(|vol| MountSpec {
                    volume_id: vol.clone(),
                    intent: MountIntent::Ro,
                    branch_id: None,
                })
                .collect(),
            secrets: Vec::new(),
        };
        let assembled = match assemble_authoritative_spec(
            &policy,
            &status,
            ws_req,
            None,
            Some(grant.clone()),
        ) {
            Ok(v) => v,
            Err((code, msg)) => {
                return write_response(writer, &ControlResponse::err(code, msg));
            }
        };
        let decision = admit_workspace_with_keys(&assembled.spec, &assembled.keys);
        if !decision.admitted {
            let reasons: Vec<String> = decision.reasons.iter().map(ToString::to_string).collect();
            return write_response(
                writer,
                &ControlResponse::policy_denied(
                    format!(
                        "gatekeeper denied agent session '{session_id}': {}",
                        reasons.join("; ")
                    ),
                    decision.spec_hash,
                    reasons,
                ),
            );
        }
    }

    server.bind_agent_session_with_mono(grant, Some(Instant::now() + ttl));
    let _session_guard = AgentSessionGuard {
        server,
        session_id: session_id.clone(),
    };

    let _ = raw_stream.set_read_timeout(None);
    let _ = writer.set_write_timeout(Some(STREAM_IO_TIMEOUT));
    write_response(
        writer,
        &ControlResponse::AgentStarted {
            session_id: session_id.clone(),
        },
    )?;

    let cancel = Arc::new(AtomicBool::new(false));
    let (input_tx, input_rx) = mpsc::channel::<AgentIoEvent>();
    let writer_mtx = Mutex::new(writer);

    let srv_for_listener = Arc::clone(srv_arc);
    let sid_for_listener = session_id.clone();
    let spawn_planner_listener: SpawnPlannerListenerFn = Box::new(move |listener, stop_flag| {
        thread::spawn(move || {
            let _ = serve_unix_listener_for_agent_session(
                listener,
                srv_for_listener,
                sid_for_listener,
                move || stop_flag.load(Ordering::Acquire),
            );
        })
    });

    let exec_req = AgentSessionRequest {
        session_id: session_id.clone(),
        volumes: dedup_vols,
        rootfs: args.rootfs,
        egress: args.egress,
        command: args.command,
        ttl,
    };

    let exec_res = std::thread::scope(|scope| {
        let cancel_in = Arc::clone(&cancel);
        let reader_handle = scope.spawn(move || {
            loop {
                match read_bounded_line(reader, MAX_REQUEST_BYTES) {
                    Ok(ReadFrame::Line(line)) => {
                        let Ok(frame) = serde_json::from_slice::<AgentFrame>(&line) else {
                            cancel_in.store(true, Ordering::Release);
                            break;
                        };
                        match frame {
                            AgentFrame::Input { data_hex } => {
                                if let Ok(bytes) = decode_hex_vec(&data_hex) {
                                    let _ = input_tx.send(AgentIoEvent::Input(bytes));
                                } else {
                                    cancel_in.store(true, Ordering::Release);
                                    break;
                                }
                            }
                            AgentFrame::Resize { rows, cols } => {
                                if rows > 0 && cols > 0 {
                                    let _ = input_tx.send(AgentIoEvent::Resize { rows, cols });
                                }
                            }
                            AgentFrame::StdinEof {} => {
                                let _ = input_tx.send(AgentIoEvent::StdinEof);
                            }
                            AgentFrame::Close {} => {
                                cancel_in.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                    Ok(ReadFrame::Eof | ReadFrame::TooLarge) | Err(_) => {
                        cancel_in.store(true, Ordering::Release);
                        break;
                    }
                }
            }
        });

        let on_output = |bytes: &[u8]| -> bool {
            let Ok(mut w) = writer_mtx.lock() else {
                cancel.store(true, Ordering::Release);
                return false;
            };
            let frame = ControlResponse::AgentOutput {
                data_hex: encode_hex(bytes),
            };
            if write_response(&mut *w, &frame).is_err() {
                cancel.store(true, Ordering::Release);
                return false;
            }
            true
        };

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            agent_executor.run_agent_session(
                &exec_req,
                input_rx,
                &on_output,
                Arc::clone(&cancel),
                spawn_planner_listener,
            )
        }));
        cancel.store(true, Ordering::Release);
        let _ = raw_stream.shutdown(Shutdown::Read);
        let _ = reader_handle.join();
        res
    });

    drop(_session_guard);

    let resp = match exec_res {
        Ok(Ok(outcome)) => ControlResponse::ok(ControlResult::AgentSession {
            session_id,
            exit_code: outcome.exit_code,
            timed_out: outcome.timed_out,
        }),
        Ok(Err(err)) => {
            let (code, msg) = err.into_error_parts();
            ControlResponse::err(code, msg)
        }
        Err(_) => ControlResponse::err(
            ErrorCode::Internal,
            "agent session executor panicked; session revoked",
        ),
    };
    if let Ok(mut w) = writer_mtx.lock() {
        let _ = write_response(&mut *w, &resp);
    }
    Ok(())
}
