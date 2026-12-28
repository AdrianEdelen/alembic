#![forbid(unsafe_code)]

pub mod host_policy;
pub mod model;
pub mod policy;

pub use host_policy::{
    DEFAULT_POLICY_FILENAME, HostPolicy, HostPolicyError, HostPolicyStore, parse_pubkey_hex,
    validate_id,
};
pub use model::{
    ActiveLease, EgressClass, Integrity, LeaseKind, MountIntent, MountSpec,
    OVERRIDE_SIGNING_DOMAIN, OverrideGrant, PipeSpec, SecretSpec, Sensitivity, ServiceSpec,
    SystemSpec, VolumeMode, VolumeSpec, WorkspaceReq, canonical_json, decode_hex_array,
    override_signing_message, sign_override_grant, spec_hash, verify_override_grant,
};
pub use policy::{AdmissionDecision, DenyReason, admit_workspace, admit_workspace_with_keys};
