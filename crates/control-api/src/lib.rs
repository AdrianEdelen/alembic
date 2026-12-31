//! Typed Layer 3 Control API served as newline-delimited JSON-RPC over a Unix domain socket.

#![deny(unsafe_code)]

mod handlers;
pub mod peer_cred;
mod session;
mod transfer;
mod transport;
mod wire;

pub use handlers::ControlServer;
pub use peer_cred::{
    PeerCred, current_euid, install_shutdown_handler, peer_cred, peer_in_any_group,
    resolve_group_gid_from_etc, resolve_user_from_passwd,
};
pub use transport::{
    bind_unix_socket, call_unix, call_unix_agent, call_unix_agent_with_resize, call_unix_export,
    call_unix_import, call_unix_streaming, call_unix_with_timeout, handle_unix_stream_for_role,
    serve_unix_listener_for_agent_session, serve_unix_listener_for_role, serve_unix_listener_while,
};
pub use wire::{
    ACCEPT_ERROR_BACKOFF, ACCEPT_POLL_INTERVAL, AgentFrame, AgentIoEvent, AgentSessionExecutor,
    AgentSessionOutcome, AgentSessionRequest, BackendError, BoundSocketGuard,
    CLIENT_TIMEOUT_SLACK_SECS, ClientRole, ControlRequest, ControlResponse, ControlResult,
    DEFAULT_AGENT_TTL_SECS, DEFAULT_CONTROL_SOCKET, DEFAULT_PLANNER_SOCKET, EgressTarget,
    ErrorCode, IMAGE_PULL_TIMEOUT_SECS, ImageManager, ImportFrame, MAX_AGENT_TTL_SECS,
    MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, MAX_RUN_TIMEOUT_SECS, MAX_SECRET_BYTES, PulledImageInfo,
    RemovedImageInfo, SHUTDOWN_DRAIN_TIMEOUT, STREAM_IO_TIMEOUT, SecretManager, SecretSummary,
    SpawnPlannerListenerFn, WorkspaceExecOutcome, WorkspaceExecRequest, WorkspaceExecutor,
};
