#![forbid(unsafe_code)]

pub mod host_policy;
pub mod model;
pub mod persist;
pub mod policy;
pub mod session_taint;

pub use host_policy::{HostPolicy, HostPolicyError, MAX_ID_LEN, parse_pubkey_hex, validate_id};
pub use model::{
    ActiveLease, EgressClass, Integrity, LeaseKind, MountIntent, MountSpec,
    OVERRIDE_SIGNING_DOMAIN, OverrideGrant, PipeSpec, SecretSpec, Sensitivity, ServiceSpec,
    SessionGrant, SystemSpec, VolumeMode, VolumeSpec, WorkspaceReq, canonical_json,
    override_signing_message, sign_override_grant, spec_hash, verify_override_grant,
};
pub use persist::{
    AtomicFileLock, O_NOFOLLOW, O_NONBLOCK, atomic_write_bytes, atomic_write_json,
    decode_hex_array, decode_hex_vec, encode_hex, fsync_dir, is_pid_alive, lock_path_for,
    sweep_stale_tmps, unique_tmp_path,
};
pub use policy::{AdmissionDecision, DenyReason, admit_workspace, admit_workspace_with_keys};
pub use session_taint::{
    PlannerTaintState, VolumeTaintInfo, check_agent_session_start, check_planner_volume_read,
    check_planner_workspace_taint, record_planner_taint_state,
};
