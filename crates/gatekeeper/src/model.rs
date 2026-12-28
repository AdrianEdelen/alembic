use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeMode {
    #[default]
    Exclusive,
    Branchable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountIntent {
    Ro,
    ForkDiscard,
    Output,
    BranchCommit,
    ExclusiveMaintenance,
}

impl MountIntent {
    pub fn is_writable(self) -> bool {
        !matches!(self, Self::Ro)
    }

    pub fn reads_volume(self) -> bool {
        !matches!(self, Self::Output)
    }

    pub fn writes_persistent_volume(self) -> bool {
        matches!(
            self,
            Self::Output | Self::BranchCommit | Self::ExclusiveMaintenance
        )
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    Public,
    #[default]
    Sensitive,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Integrity {
    #[default]
    Trusted,
    Untrusted,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", try_from = "RawEgressClass")]
pub enum EgressClass {
    #[default]
    None,
    Restricted {
        policy_id: String,
    },
    Unrestricted,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEgressClass {
    kind: String,
    #[serde(default)]
    policy_id: Option<String>,
}

impl TryFrom<RawEgressClass> for EgressClass {
    type Error = String;

    fn try_from(raw: RawEgressClass) -> Result<Self, Self::Error> {
        match (raw.kind.as_str(), raw.policy_id) {
            ("none", None) => Ok(Self::None),
            ("unrestricted", None) => Ok(Self::Unrestricted),
            ("restricted", Some(policy_id)) if !policy_id.is_empty() => {
                Ok(Self::Restricted { policy_id })
            }
            ("restricted", _) => Err("restricted egress requires non-empty policy_id".into()),
            ("none" | "unrestricted", Some(_)) => {
                Err("policy_id is only allowed when kind is 'restricted'".into())
            }
            (other, _) => Err(format!("unknown egress kind '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeSpec {
    pub id: String,
    #[serde(default)]
    pub mode: VolumeMode,
    #[serde(default)]
    pub sensitivity: Sensitivity,
    #[serde(default)]
    pub integrity: Integrity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSpec {
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountSpec {
    pub volume_id: String,
    pub intent: MountIntent,
    #[serde(default)]
    pub branch_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipeSpec {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    pub id: String,
    #[serde(default)]
    pub integrity: Integrity,
    #[serde(default)]
    pub has_ingress: bool,
    #[serde(default)]
    pub egress: EgressClass,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    #[serde(default)]
    pub secrets: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseKind {
    Permanent,
    Maint,
    Branch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveLease {
    pub volume_id: String,
    pub holder: String,
    pub kind: LeaseKind,
    #[serde(default)]
    pub branch_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverrideGrant {
    pub spec_hash: String,
    pub target_egress: EgressClass,
    pub expires_at: u64,
    pub reason: String,
    pub principal: String,
    #[serde(default)]
    pub signer_pubkey_hex: String,
    #[serde(default)]
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceReq {
    pub id: String,
    #[serde(default)]
    pub integrity: Integrity,
    #[serde(default)]
    pub egress: EgressClass,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    #[serde(default)]
    pub secrets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemSpec {
    #[serde(default)]
    pub volumes: Vec<VolumeSpec>,
    #[serde(default)]
    pub secrets: Vec<SecretSpec>,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
    #[serde(default)]
    pub pipes: Vec<PipeSpec>,
    #[serde(default)]
    pub active_leases: Vec<ActiveLease>,
    #[serde(default)]
    pub allowed_restricted_tainted_policies: Vec<String>,
    pub workspace: WorkspaceReq,
    #[serde(default)]
    pub now_epoch_s: u64,
    #[serde(default)]
    pub override_grant: Option<OverrideGrant>,
}

/// Topology projection hashed to bind `OverrideGrant.spec_hash` without circularity.
/// Excludes `override_grant`, `now_epoch_s`, and transient `active_leases`.
#[derive(Serialize)]
struct HashableTopology<'a> {
    allowed_restricted_tainted_policies: &'a [String],
    pipes: &'a [PipeSpec],
    secrets: &'a [SecretSpec],
    services: &'a [ServiceSpec],
    volumes: &'a [VolumeSpec],
    workspace: &'a WorkspaceReq,
}

fn sort_json_value(value: Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.into_iter().map(sort_json_value).collect()),
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut sorted = Map::new();
            for (k, v) in entries {
                sorted.insert(k, sort_json_value(v));
            }
            Value::Object(sorted)
        }
        other => other,
    }
}

/// Serialize any `Serialize` value into deterministic compact JSON with sorted object keys.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let raw = serde_json::to_value(value)?;
    let sorted = sort_json_value(raw);
    serde_json::to_string(&sorted)
}

/// Compute the deterministic lowercase hex SHA-256 `spec_hash` for a `SystemSpec`.
pub fn spec_hash(spec: &SystemSpec) -> String {
    let topology = HashableTopology {
        allowed_restricted_tainted_policies: &spec.allowed_restricted_tainted_policies,
        pipes: &spec.pipes,
        secrets: &spec.secrets,
        services: &spec.services,
        volumes: &spec.volumes,
        workspace: &spec.workspace,
    };
    let canonical = canonical_json(&topology).unwrap_or_default();
    let digest = Sha256::digest(canonical.as_bytes());
    encode_hex(&digest)
}

/// Domain separation prefix for Ed25519 `OverrideGrant` signatures.
pub const OVERRIDE_SIGNING_DOMAIN: &[u8] = b"alembic-override-v1:";

#[derive(Serialize)]
struct SignableOverride<'a> {
    expires_at: u64,
    principal: &'a str,
    reason: &'a str,
    spec_hash: &'a str,
    target_egress: &'a EgressClass,
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode an exact-length hex string into a fixed-size byte array.
pub fn decode_hex_array<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[i * 2])?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

/// Construct the domain-separated canonical signing message for an `OverrideGrant`:
/// `b"alembic-override-v1:" || canonical_json({expires_at, principal, reason, spec_hash, target_egress})`.
pub fn override_signing_message(grant: &OverrideGrant) -> Result<Vec<u8>, serde_json::Error> {
    let signable = SignableOverride {
        expires_at: grant.expires_at,
        principal: &grant.principal,
        reason: &grant.reason,
        spec_hash: &grant.spec_hash,
        target_egress: &grant.target_egress,
    };
    let canonical = canonical_json(&signable)?;
    let mut msg = Vec::with_capacity(OVERRIDE_SIGNING_DOMAIN.len() + canonical.len());
    msg.extend_from_slice(OVERRIDE_SIGNING_DOMAIN);
    msg.extend_from_slice(canonical.as_bytes());
    Ok(msg)
}

/// Sign an `OverrideGrant` with a 32-byte Ed25519 secret key seed.
pub fn sign_override_grant(
    mut grant: OverrideGrant,
    signing_key_bytes: &[u8; 32],
) -> OverrideGrant {
    let signing_key = SigningKey::from_bytes(signing_key_bytes);
    let verifying_key = signing_key.verifying_key();
    let msg = override_signing_message(&grant).expect("OverrideGrant is always JSON-serializable");
    let signature = signing_key.sign(&msg);
    grant.signer_pubkey_hex = encode_hex(&verifying_key.to_bytes());
    grant.signature_hex = encode_hex(&signature.to_bytes());
    grant
}

/// Verify an `OverrideGrant`'s Ed25519 signature against out-of-band `trusted_pubkeys`.
/// Fails closed if `trusted_pubkeys` is empty or any encoding/signature check fails.
pub fn verify_override_grant(grant: &OverrideGrant, trusted_pubkeys: &[[u8; 32]]) -> bool {
    if trusted_pubkeys.is_empty() {
        return false;
    }
    let Some(pubkey_bytes) = decode_hex_array::<32>(&grant.signer_pubkey_hex) else {
        return false;
    };
    if !trusted_pubkeys.iter().any(|k| k == &pubkey_bytes) {
        return false;
    }
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pubkey_bytes) else {
        return false;
    };
    let Some(sig_bytes) = decode_hex_array::<64>(&grant.signature_hex) else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_bytes);
    let Ok(msg) = override_signing_message(grant) else {
        return false;
    };
    verifying_key.verify_strict(&msg, &signature).is_ok()
}
