//! Unix domain socket listener, dispatch loop, and client RPC helpers.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use alembic_gatekeeper::persist::{decode_hex_vec, encode_hex};
use state_btrfs::CoWDriver;

use crate::handlers::ControlServer;
use crate::peer_cred;
use crate::session::SessionKey;
use crate::transfer::{
    ReadFrame, StartAgentArgs, handle_start_agent_session, handle_streamed_export,
    handle_streamed_import, read_bounded_line, write_json_line, write_response,
};
use crate::wire::{
    ACCEPT_ERROR_BACKOFF, ACCEPT_POLL_INTERVAL, AgentFrame, CLIENT_TIMEOUT_SLACK_SECS, ClientRole,
    ControlRequest, ControlResponse, DEFAULT_RUN_TIMEOUT_SECS, ErrorCode, IMAGE_PULL_TIMEOUT_SECS,
    ImportFrame, MAX_CONCURRENT_CLIENTS, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    MAX_RUN_TIMEOUT_SECS, SHUTDOWN_DRAIN_TIMEOUT, SOCKET_IO_TIMEOUT, STREAM_IO_TIMEOUT,
};

/// Handle a single connected Unix domain socket client under `role`.
/// Enforces `SO_PEERCRED` peer-UID/group authorization for `role` before reading any request bytes.
pub fn handle_unix_stream_for_role<D: CoWDriver + Send + 'static>(
    stream: UnixStream,
    server: &ControlServer<D>,
    role: ClientRole,
) -> io::Result<()> {
    handle_unix_stream_inner(stream, server, None, role)
}

fn handle_unix_stream_inner<D: CoWDriver + Send + 'static>(
    stream: UnixStream,
    server: &ControlServer<D>,
    server_arc: Option<&Arc<ControlServer<D>>>,
    role: ClientRole,
) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
    let mut writer = stream.try_clone()?;

    let peer_uid = match peer_cred::peer_cred(&stream) {
        Ok(cred) if server.is_peer_authorized(role, cred) => cred.uid,
        Ok(cred) => {
            let resp = ControlResponse::err(
                ErrorCode::Unauthorized,
                format!(
                    "peer uid {} (gid {}) is not authorized for {role:?} socket",
                    cred.uid, cred.gid
                ),
            );
            let _ = write_response(&mut writer, &resp);
            return Ok(());
        }
        Err(err) => {
            let resp = ControlResponse::err(
                ErrorCode::Unauthorized,
                format!("peer credential check failed: {err}"),
            );
            let _ = write_response(&mut writer, &resp);
            return Ok(());
        }
    };

    let raw_stream = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let session_key = SessionKey::PeerUid(peer_uid);

    loop {
        match read_bounded_line(&mut reader, MAX_REQUEST_BYTES)? {
            ReadFrame::Eof => break,
            ReadFrame::TooLarge => {
                let resp = ControlResponse::err(
                    ErrorCode::RequestTooLarge,
                    format!("request exceeds {MAX_REQUEST_BYTES} byte limit"),
                );
                write_response(&mut writer, &resp)?;
                // Fail closed: drop the connection so remaining oversized bytes are never parsed.
                break;
            }
            ReadFrame::Line(line) => {
                if let Ok(req) = serde_json::from_slice::<ControlRequest>(&line) {
                    match req {
                        ControlRequest::ImportVolume {
                            volume,
                            max_bytes,
                            max_entries,
                        } => {
                            if role != ClientRole::Operator {
                                write_response(
                                    &mut writer,
                                    &ControlResponse::err(
                                        ErrorCode::Unauthorized,
                                        "operation requires operator role",
                                    ),
                                )?;
                                continue;
                            }
                            let _ = reader.get_ref().set_read_timeout(Some(STREAM_IO_TIMEOUT));
                            let _ = writer.set_write_timeout(Some(STREAM_IO_TIMEOUT));
                            handle_streamed_import(
                                server,
                                &mut reader,
                                &mut writer,
                                volume,
                                max_bytes,
                                max_entries,
                            )?;
                            // End connection after a streaming import so partial/aborted streams never desync.
                            break;
                        }
                        ControlRequest::ExportVolume { volume, snapshot } => {
                            if role != ClientRole::Operator {
                                write_response(
                                    &mut writer,
                                    &ControlResponse::err(
                                        ErrorCode::Unauthorized,
                                        "operation requires operator role",
                                    ),
                                )?;
                                continue;
                            }
                            let _ = reader.get_ref().set_read_timeout(Some(STREAM_IO_TIMEOUT));
                            let _ = writer.set_write_timeout(Some(STREAM_IO_TIMEOUT));
                            handle_streamed_export(server, &mut writer, volume, snapshot)?;
                            break;
                        }
                        ControlRequest::StartAgentSession {
                            volumes,
                            rootfs,
                            egress,
                            command,
                            ttl_secs,
                        } => {
                            if role != ClientRole::Operator {
                                write_response(
                                    &mut writer,
                                    &ControlResponse::err(
                                        ErrorCode::Unauthorized,
                                        "operation requires operator role",
                                    ),
                                )?;
                                continue;
                            }
                            handle_start_agent_session(
                                server,
                                server_arc,
                                &mut reader,
                                &raw_stream,
                                &mut writer,
                                StartAgentArgs {
                                    volumes,
                                    rootfs,
                                    egress,
                                    command,
                                    ttl_secs,
                                },
                            )?;
                            break;
                        }
                        _ => {}
                    }
                }
                let chunk_writer = Mutex::new(&mut writer);
                let on_chunk = |data: &str| {
                    if let Ok(mut w) = chunk_writer.lock() {
                        let frame = ControlResponse::Chunk {
                            data: data.to_string(),
                        };
                        let _ = write_response(&mut *w, &frame);
                    }
                };
                let resp =
                    server.handle_raw_line_with_session(role, &session_key, &line, &on_chunk);
                write_response(&mut writer, &resp)?;
            }
        }
    }
    Ok(())
}

struct ClientGuard(Arc<AtomicUsize>);
impl Drop for ClientGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_client(active: &Arc<AtomicUsize>) -> Option<ClientGuard> {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= MAX_CONCURRENT_CLIENTS {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ClientGuard(Arc::clone(active))),
            Err(actual) => cur = actual,
        }
    }
}

/// Bind a Unix domain socket restricted to owner-only (`0o600`) permissions.
pub fn bind_unix_socket(path: &Path) -> io::Result<UnixListener> {
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Serve newline-delimited JSON-RPC requests over a bound Unix domain socket listener
/// enforcing `role` (`SO_PEERCRED` allowlist + per-role operation gating).
pub fn serve_unix_listener_for_role<D: CoWDriver + Send + 'static>(
    listener: UnixListener,
    server: Arc<ControlServer<D>>,
    role: ClientRole,
) -> io::Result<()> {
    serve_unix_listener_while(listener, server, role, || false)
}

/// Serve newline-delimited JSON-RPC requests while `!is_shutdown()`, then drain in-flight
/// workers for up to [`SHUTDOWN_DRAIN_TIMEOUT`] before returning.
pub fn serve_unix_listener_while<D: CoWDriver + Send + 'static>(
    listener: UnixListener,
    server: Arc<ControlServer<D>>,
    role: ClientRole,
    is_shutdown: impl Fn() -> bool,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let active = Arc::new(AtomicUsize::new(0));
    while !is_shutdown() {
        let stream = match listener.accept() {
            Ok((s, _)) => {
                let _ = s.set_nonblocking(false);
                s
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
                continue;
            }
            Err(e) => {
                eprintln!("control-api: transient accept error: {e}");
                thread::sleep(ACCEPT_ERROR_BACKOFF);
                continue;
            }
        };
        let Some(guard) = try_acquire_client(&active) else {
            drop(stream);
            continue;
        };
        let srv = Arc::clone(&server);
        thread::spawn(move || {
            let _guard = guard;
            let _ = handle_unix_stream_inner(stream, &srv, Some(&srv), role);
        });
    }
    let drain_deadline = Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
    while active.load(Ordering::Acquire) > 0 && Instant::now() < drain_deadline {
        thread::sleep(ACCEPT_POLL_INTERVAL);
    }
    Ok(())
}

/// Serve a session-scoped `ClientRole::Planner` listener (bound to a Planner Box `AF_VSOCK`
/// host socket). Verifies the peer is the daemon's own effective UID and fails closed whenever
/// `session_id` has been revoked.
pub fn serve_unix_listener_for_agent_session<D: CoWDriver + Send + 'static>(
    listener: UnixListener,
    server: Arc<ControlServer<D>>,
    session_id: String,
    is_shutdown: impl Fn() -> bool,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let active = Arc::new(AtomicUsize::new(0));
    let expected_uid = peer_cred::current_euid();
    let session_key = SessionKey::AgentSession(session_id.clone());
    while !is_shutdown() {
        let stream = match listener.accept() {
            Ok((s, _)) => {
                let _ = s.set_nonblocking(false);
                s
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
                continue;
            }
            Err(_) => {
                thread::sleep(ACCEPT_ERROR_BACKOFF);
                continue;
            }
        };
        let Some(guard) = try_acquire_client(&active) else {
            drop(stream);
            continue;
        };
        let srv = Arc::clone(&server);
        let sk = session_key.clone();
        let sid = session_id.clone();
        thread::spawn(move || {
            let _guard = guard;
            let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
            let Ok(mut writer) = stream.try_clone() else {
                return;
            };
            match peer_cred::peer_cred(&stream) {
                Ok(cred) if cred.uid == expected_uid => {}
                _ => {
                    let _ = write_response(
                        &mut writer,
                        &ControlResponse::err(
                            ErrorCode::Unauthorized,
                            "agent planner vsock peer UID mismatch",
                        ),
                    );
                    return;
                }
            }
            let mut reader = BufReader::new(stream);
            loop {
                match read_bounded_line(&mut reader, MAX_REQUEST_BYTES) {
                    Ok(ReadFrame::Eof) => break,
                    Ok(ReadFrame::TooLarge) => {
                        let _ = write_response(
                            &mut writer,
                            &ControlResponse::err(
                                ErrorCode::RequestTooLarge,
                                format!("request exceeds {MAX_REQUEST_BYTES} byte limit"),
                            ),
                        );
                        break;
                    }
                    Ok(ReadFrame::Line(line)) => {
                        if !srv.has_agent_session(&sid) {
                            let _ = write_response(
                                &mut writer,
                                &ControlResponse::err(
                                    ErrorCode::Unauthorized,
                                    format!("agent session '{sid}' has been revoked"),
                                ),
                            );
                            break;
                        }
                        let chunk_writer = Mutex::new(&mut writer);
                        let on_chunk = |data: &str| {
                            if let Ok(mut w) = chunk_writer.lock() {
                                let frame = ControlResponse::Chunk {
                                    data: data.to_string(),
                                };
                                let _ = write_response(&mut *w, &frame);
                            }
                        };
                        let resp = srv.handle_raw_line_with_session(
                            ClientRole::Planner,
                            &sk,
                            &line,
                            &on_chunk,
                        );
                        if write_response(&mut writer, &resp).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
    }
    let drain_deadline = Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
    while active.load(Ordering::Acquire) > 0 && Instant::now() < drain_deadline {
        thread::sleep(ACCEPT_POLL_INTERVAL);
    }
    Ok(())
}

fn default_timeout_for_request(req: &ControlRequest) -> Duration {
    match req {
        ControlRequest::RunWorkspace { timeout_secs, .. } => Duration::from_secs(
            timeout_secs
                .unwrap_or(DEFAULT_RUN_TIMEOUT_SECS)
                .saturating_add(CLIENT_TIMEOUT_SLACK_SECS)
                .min(MAX_RUN_TIMEOUT_SECS.saturating_add(CLIENT_TIMEOUT_SLACK_SECS)),
        ),
        ControlRequest::ImagePull { .. } => Duration::from_secs(IMAGE_PULL_TIMEOUT_SECS),
        _ => SOCKET_IO_TIMEOUT,
    }
}

fn call_unix_inner(
    socket_path: &Path,
    req: &ControlRequest,
    timeout: Duration,
    mut on_chunk: Option<&mut dyn FnMut(&str)>,
) -> io::Result<ControlResponse> {
    let mut stream = UnixStream::connect(socket_path)?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
    let mut payload = serde_json::to_vec(req).map_err(io::Error::other)?;
    payload.push(b'\n');
    // If the server immediately rejected the peer (e.g., SO_PEERCRED unauthorized) and closed
    // its end before our write lands, still read its structured error response.
    if let Err(err) = stream.write_all(&payload).and_then(|()| stream.flush())
        && !matches!(
            err.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        )
    {
        return Err(err);
    }

    let mut reader = BufReader::new(stream);
    loop {
        match read_bounded_line(&mut reader, MAX_RESPONSE_BYTES)? {
            ReadFrame::Line(bytes) => {
                let resp: ControlResponse =
                    serde_json::from_slice(&bytes).map_err(io::Error::other)?;
                match resp {
                    ControlResponse::Chunk { data } => {
                        if let Some(cb) = on_chunk.as_deref_mut() {
                            cb(&data);
                        }
                    }
                    terminal => return Ok(terminal),
                }
            }
            ReadFrame::Eof => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "control server closed connection without response",
                ));
            }
            ReadFrame::TooLarge => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("control response exceeds {MAX_RESPONSE_BYTES} byte limit"),
                ));
            }
        }
    }
}

/// Convenience client helper for sending one typed request over a Unix socket.
pub fn call_unix(socket_path: &Path, req: &ControlRequest) -> io::Result<ControlResponse> {
    call_unix_inner(socket_path, req, default_timeout_for_request(req), None)
}

/// Send one typed request over a Unix socket with an explicit read/write timeout.
pub fn call_unix_with_timeout(
    socket_path: &Path,
    req: &ControlRequest,
    timeout: Duration,
) -> io::Result<ControlResponse> {
    call_unix_inner(socket_path, req, timeout, None)
}

/// Send one typed request and invoke `on_chunk` for each live `ControlResponse::Chunk` frame
/// received before the terminal `Ok` or `Error` response.
pub fn call_unix_streaming<F: FnMut(&str)>(
    socket_path: &Path,
    req: &ControlRequest,
    mut on_chunk: F,
) -> io::Result<ControlResponse> {
    call_unix_inner(
        socket_path,
        req,
        default_timeout_for_request(req),
        Some(&mut on_chunk),
    )
}

/// Perform a streaming `ImportVolume` RPC over `socket_path`.
/// Waits for `ControlResponse::Ready {}`, calls `stream_fn` to emit `ImportFrame`s, then sends
/// `Finish` (or `Abort` if `stream_fn` returns `Err`) and returns the server's terminal response.
pub fn call_unix_import<F>(
    socket_path: &Path,
    volume: &str,
    max_bytes: Option<u64>,
    max_entries: Option<usize>,
    stream_fn: F,
) -> io::Result<ControlResponse>
where
    F: FnOnce(&mut dyn FnMut(&ImportFrame) -> io::Result<()>) -> io::Result<()>,
{
    let mut stream = UnixStream::connect(socket_path)?;
    let _ = stream.set_read_timeout(Some(STREAM_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(STREAM_IO_TIMEOUT));
    let req = ControlRequest::ImportVolume {
        volume: volume.to_string(),
        max_bytes,
        max_entries,
    };
    if let Err(err) = write_json_line(&mut stream, &req)
        && !matches!(
            err.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        )
    {
        return Err(err);
    }

    let mut reader = BufReader::new(stream.try_clone()?);
    match read_bounded_line(&mut reader, MAX_RESPONSE_BYTES)? {
        ReadFrame::Line(bytes) => {
            let resp: ControlResponse = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            match resp {
                ControlResponse::Ready {} => {}
                terminal => return Ok(terminal),
            }
        }
        ReadFrame::Eof => {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "control server closed connection before import Ready",
            ));
        }
        ReadFrame::TooLarge => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "import Ready response too large",
            ));
        }
    }

    let mut send_err: Option<io::Error> = None;
    let stream_res = {
        let mut emit = |frame: &ImportFrame| -> io::Result<()> {
            if let Err(e) = write_json_line(&mut stream, frame) {
                send_err = Some(io::Error::new(e.kind(), e.to_string()));
                return Err(e);
            }
            Ok(())
        };
        stream_fn(&mut emit)
    };

    if let Err(err) = stream_res {
        if send_err.is_none() {
            let _ = write_json_line(
                &mut stream,
                &ImportFrame::Abort {
                    reason: err.to_string(),
                },
            );
            let _ = read_bounded_line(&mut reader, MAX_RESPONSE_BYTES);
            return Err(err);
        }
        if let Ok(ReadFrame::Line(bytes)) = read_bounded_line(&mut reader, MAX_RESPONSE_BYTES)
            && let Ok(resp) = serde_json::from_slice::<ControlResponse>(&bytes)
        {
            return Ok(resp);
        }
        return Err(err);
    }

    if let Err(err) = write_json_line(&mut stream, &ImportFrame::Finish {})
        && !matches!(
            err.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        )
    {
        return Err(err);
    }

    match read_bounded_line(&mut reader, MAX_RESPONSE_BYTES)? {
        ReadFrame::Line(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
        ReadFrame::Eof => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "control server closed connection without import result",
        )),
        ReadFrame::TooLarge => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "import terminal response too large",
        )),
    }
}

/// Perform a streaming `ExportVolume` RPC over `socket_path`, invoking `on_frame` for each
/// `ExportDir`/`ExportFileBegin`/`ExportFileChunk`/`ExportFileEnd` frame before returning the
/// terminal `Ok` or `Error` response.
pub fn call_unix_export<F>(
    socket_path: &Path,
    volume: &str,
    snapshot: Option<&str>,
    mut on_frame: F,
) -> io::Result<ControlResponse>
where
    F: FnMut(ControlResponse) -> io::Result<()>,
{
    let mut stream = UnixStream::connect(socket_path)?;
    let _ = stream.set_read_timeout(Some(STREAM_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(STREAM_IO_TIMEOUT));
    let req = ControlRequest::ExportVolume {
        volume: volume.to_string(),
        snapshot: snapshot.map(str::to_owned),
    };
    if let Err(err) = write_json_line(&mut stream, &req)
        && !matches!(
            err.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        )
    {
        return Err(err);
    }

    let mut reader = BufReader::new(stream);
    loop {
        match read_bounded_line(&mut reader, MAX_RESPONSE_BYTES)? {
            ReadFrame::Line(bytes) => {
                let resp: ControlResponse =
                    serde_json::from_slice(&bytes).map_err(io::Error::other)?;
                match resp {
                    ControlResponse::ExportDir { .. }
                    | ControlResponse::ExportFileBegin { .. }
                    | ControlResponse::ExportFileChunk { .. }
                    | ControlResponse::ExportFileEnd {}
                    | ControlResponse::ExportSymlink { .. } => {
                        on_frame(resp)?;
                    }
                    terminal => return Ok(terminal),
                }
            }
            ReadFrame::Eof => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "control server closed connection without export result",
                ));
            }
            ReadFrame::TooLarge => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "export response frame too large",
                ));
            }
        }
    }
}

/// Perform an interactive `StartAgentSession` RPC over `socket_path`.
/// Streams bytes from `stdin_reader` as `AgentFrame::Input` (emitting `AgentFrame::StdinEof`
/// on EOF without closing the session), optionally forwards `(rows, cols)` terminal resizes
/// as `AgentFrame::Resize`, and invokes `on_output` for every sanitized guest PTY chunk before
/// returning the terminal `Ok` or `Error` response.
///
/// Takes `stdin_reader: R + 'static` so a blocking interactive TTY read never stalls process
/// exit once the microVM terminates.
pub fn call_unix_agent_with_resize<R, F>(
    socket_path: &Path,
    req: &ControlRequest,
    mut stdin_reader: R,
    resize_rx: Option<mpsc::Receiver<(u16, u16)>>,
    mut on_output: F,
) -> io::Result<ControlResponse>
where
    R: Read + Send + 'static,
    F: FnMut(&[u8]) -> io::Result<()>,
{
    let mut writer = UnixStream::connect(socket_path)?;
    let _ = writer.set_read_timeout(None);
    let _ = writer.set_write_timeout(Some(STREAM_IO_TIMEOUT));
    if let Err(err) = write_json_line(&mut writer, req)
        && !matches!(
            err.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        )
    {
        return Err(err);
    }

    let mut reader = BufReader::new(writer.try_clone()?);
    match read_bounded_line(&mut reader, MAX_RESPONSE_BYTES)? {
        ReadFrame::Line(bytes) => {
            let resp: ControlResponse = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            match resp {
                ControlResponse::AgentStarted { .. } => {}
                terminal => return Ok(terminal),
            }
        }
        ReadFrame::Eof => {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "control server closed connection before AgentStarted",
            ));
        }
        ReadFrame::TooLarge => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "AgentStarted frame too large",
            ));
        }
    }

    let done = Arc::new(AtomicBool::new(false));
    let tx = Arc::new(Mutex::new(writer));

    let resize_handle = resize_rx.map(|rx| {
        let done_r = Arc::clone(&done);
        let tx_r = Arc::clone(&tx);
        thread::spawn(move || {
            loop {
                if done_r.load(Ordering::Acquire) {
                    break;
                }
                match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok((rows, cols)) if rows > 0 && cols > 0 => {
                        let Ok(mut guard) = tx_r.lock() else {
                            break;
                        };
                        if write_json_line(&mut *guard, &AgentFrame::Resize { rows, cols }).is_err()
                        {
                            break;
                        }
                    }
                    Ok(_) => continue,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        })
    });

    let done_in = Arc::clone(&done);
    let tx_in = Arc::clone(&tx);
    thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            if done_in.load(Ordering::Acquire) {
                break;
            }
            match stdin_reader.read(&mut buf) {
                Ok(0) => {
                    if let Ok(mut guard) = tx_in.lock() {
                        let _ = write_json_line(&mut *guard, &AgentFrame::StdinEof {});
                    }
                    break;
                }
                Ok(n) => {
                    let frame = AgentFrame::Input {
                        data_hex: encode_hex(&buf[..n]),
                    };
                    let Ok(mut guard) = tx_in.lock() else {
                        break;
                    };
                    if write_json_line(&mut *guard, &frame).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    if let Ok(mut guard) = tx_in.lock() {
                        let _ = write_json_line(&mut *guard, &AgentFrame::Close {});
                    }
                    break;
                }
            }
        }
    });

    let result = loop {
        match read_bounded_line(&mut reader, MAX_RESPONSE_BYTES) {
            Ok(ReadFrame::Line(bytes)) => {
                let resp: ControlResponse = match serde_json::from_slice(&bytes) {
                    Ok(r) => r,
                    Err(e) => break Err(io::Error::other(e)),
                };
                match resp {
                    ControlResponse::AgentOutput { data_hex } => {
                        let decoded = match decode_hex_vec(&data_hex) {
                            Ok(b) => b,
                            Err(e) => {
                                break Err(io::Error::new(io::ErrorKind::InvalidData, e));
                            }
                        };
                        if let Err(e) = on_output(&decoded) {
                            break Err(e);
                        }
                    }
                    terminal => break Ok(terminal),
                }
            }
            Ok(ReadFrame::Eof) => {
                break Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "control server closed connection during agent session",
                ));
            }
            Ok(ReadFrame::TooLarge) => {
                break Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "agent output frame too large",
                ));
            }
            Err(e) => break Err(e),
        }
    };
    done.store(true, Ordering::Release);
    let _ = reader.get_ref().shutdown(Shutdown::Both);
    if let Some(h) = resize_handle {
        let _ = h.join();
    }
    result
}

/// Convenience wrapper for [`call_unix_agent_with_resize`] without resize events.
pub fn call_unix_agent<R, F>(
    socket_path: &Path,
    req: &ControlRequest,
    stdin_reader: R,
    on_output: F,
) -> io::Result<ControlResponse>
where
    R: Read + Send + 'static,
    F: FnMut(&[u8]) -> io::Result<()>,
{
    call_unix_agent_with_resize(socket_path, req, stdin_reader, None, on_output)
}
