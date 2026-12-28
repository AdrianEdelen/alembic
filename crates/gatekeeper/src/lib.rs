#![forbid(unsafe_code)]

pub mod host_policy;
pub mod model;
pub mod persist;
pub mod policy;

pub use host_policy::{
    DEFAULT_POLICY_FILENAME, HostPolicy, HostPolicyError, HostPolicyStore, parse_pubkey_hex,
    validate_id,
};
pub use model::{
    ActiveLease, EgressClass, Integrity, LeaseKind, MountIntent, MountSpec,
    OVERRIDE_SIGNING_DOMAIN, OverrideGrant, PipeSpec, SecretSpec, Sensitivity, ServiceSpec,
    SystemSpec, VolumeMode, VolumeSpec, WorkspaceReq, canonical_json, override_signing_message,
    sign_override_grant, spec_hash, verify_override_grant,
};
pub use persist::{
    AtomicFileLock, atomic_write_bytes, atomic_write_json, clear_stale_lock, decode_hex_array,
    encode_hex, fsync_dir, is_pid_alive, is_stale_pid_lock, lock_path_for, sweep_stale_tmps,
    unique_tmp_path,
};
pub use policy::{AdmissionDecision, DenyReason, admit_workspace, admit_workspace_with_keys};
