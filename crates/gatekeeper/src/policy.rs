use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::host_policy::validate_id;
use crate::model::{
    ActiveLease, EgressClass, Integrity, LeaseKind, MountIntent, MountSpec, OverrideGrant,
    Sensitivity, SessionGrant, SystemSpec, VolumeMode, VolumeSpec, spec_hash,
    verify_override_grant,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    DuplicateActorId(String),
    EmptyId(&'static str),
    InvalidId(&'static str, String),
    DuplicateVolumeId(String),
    DuplicateSecretId(String),
    UnknownVolume(String),
    UnknownSecret(String),
    UnknownPipeActor(String),
    BranchCommitOnExclusive {
        volume_id: String,
    },
    ExclusiveMaintOnBranchable {
        volume_id: String,
    },
    InvalidLeaseOnBranchable {
        volume_id: String,
    },
    PermanentWritableOnBranchable {
        service_id: String,
        volume_id: String,
    },
    ExclusiveLeaseConflict {
        volume_id: String,
        holder: String,
    },
    BranchLeaseConflict {
        volume_id: String,
        holder: String,
    },
    DuplicateWritableMount {
        volume_id: String,
    },
    ExfiltrationViaIngress {
        actor_id: String,
    },
    ExfiltrationUnrestrictedEgress {
        actor_id: String,
    },
    ExfiltrationRestrictedEgressNotOptedIn {
        actor_id: String,
        policy_id: String,
    },
    SessionExpired {
        session_id: String,
    },
    SessionVolumeNotAttached {
        session_id: String,
        volume_id: String,
    },
    SessionSecretNotAllowed {
        session_id: String,
        secret_id: String,
    },
    SessionUnrestrictedEgressForbidden {
        session_id: String,
    },
    SessionWorkerEgressForbidden {
        session_id: String,
    },
    SessionEgressPolicyMismatch {
        session_id: String,
        policy_id: String,
    },
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateActorId(id) => write!(f, "duplicate actor id '{id}'"),
            Self::EmptyId(kind) => write!(f, "empty {kind} id"),
            Self::InvalidId(kind, id) => write!(f, "invalid {kind} id '{id}'"),
            Self::DuplicateVolumeId(id) => write!(f, "duplicate volume id '{id}'"),
            Self::DuplicateSecretId(id) => write!(f, "duplicate secret id '{id}'"),
            Self::UnknownVolume(id) => write!(f, "unknown volume '{id}'"),
            Self::UnknownSecret(id) => write!(f, "unknown secret '{id}'"),
            Self::UnknownPipeActor(id) => write!(f, "unknown pipe actor '{id}'"),
            Self::BranchCommitOnExclusive { volume_id } => {
                write!(
                    f,
                    "branch_commit not allowed on exclusive volume '{volume_id}'"
                )
            }
            Self::ExclusiveMaintOnBranchable { volume_id } => {
                write!(
                    f,
                    "exclusive_maintenance not allowed on branchable volume '{volume_id}'"
                )
            }
            Self::InvalidLeaseOnBranchable { volume_id } => {
                write!(
                    f,
                    "permanent/maint lease not allowed on branchable volume '{volume_id}'"
                )
            }
            Self::PermanentWritableOnBranchable {
                service_id,
                volume_id,
            } => write!(
                f,
                "permanent service '{service_id}' cannot mount branchable volume '{volume_id}' writable"
            ),
            Self::ExclusiveLeaseConflict { volume_id, holder } => write!(
                f,
                "volume '{volume_id}' already has an active lease held by '{holder}'"
            ),
            Self::BranchLeaseConflict { volume_id, holder } => write!(
                f,
                "branch of volume '{volume_id}' conflicts with active lease held by '{holder}'"
            ),
            Self::DuplicateWritableMount { volume_id } => {
                write!(f, "duplicate writable mount on volume '{volume_id}'")
            }
            Self::ExfiltrationViaIngress { actor_id } => write!(
                f,
                "reachable actor '{actor_id}' is untrusted+sensitive with ingress sink"
            ),
            Self::ExfiltrationUnrestrictedEgress { actor_id } => write!(
                f,
                "reachable actor '{actor_id}' is untrusted+sensitive with unrestricted egress"
            ),
            Self::ExfiltrationRestrictedEgressNotOptedIn {
                actor_id,
                policy_id,
            } => write!(
                f,
                "reachable actor '{actor_id}' is untrusted+sensitive with restricted egress '{policy_id}' not opted in"
            ),
            Self::SessionExpired { session_id } => {
                write!(f, "session grant '{session_id}' has expired")
            }
            Self::SessionVolumeNotAttached {
                session_id,
                volume_id,
            } => write!(
                f,
                "session grant '{session_id}' does not attach volume '{volume_id}'"
            ),
            Self::SessionSecretNotAllowed {
                session_id,
                secret_id,
            } => write!(
                f,
                "session grant '{session_id}' does not allow secret '{secret_id}'"
            ),
            Self::SessionUnrestrictedEgressForbidden { session_id } => write!(
                f,
                "session grant '{session_id}' forbids unrestricted egress"
            ),
            Self::SessionWorkerEgressForbidden { session_id } => write!(
                f,
                "worker box under session grant '{session_id}' must use egress=none"
            ),
            Self::SessionEgressPolicyMismatch {
                session_id,
                policy_id,
            } => write!(
                f,
                "session grant '{session_id}' does not authorize egress policy '{policy_id}'"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionDecision {
    pub admitted: bool,
    pub reasons: Vec<DenyReason>,
    pub spec_hash: String,
    pub workspace_untrusted: bool,
}

struct ActorView<'a> {
    id: &'a str,
    integrity: Integrity,
    has_ingress: bool,
    egress: &'a EgressClass,
    mounts: &'a [MountSpec],
    secrets: &'a [String],
}

fn collect_actors(spec: &SystemSpec) -> Vec<ActorView<'_>> {
    let mut actors = Vec::with_capacity(1 + spec.services.len());
    actors.push(ActorView {
        id: &spec.workspace.id,
        integrity: spec.workspace.integrity,
        has_ingress: false,
        egress: &spec.workspace.egress,
        mounts: &spec.workspace.mounts,
        secrets: &spec.workspace.secrets,
    });
    for svc in &spec.services {
        actors.push(ActorView {
            id: &svc.id,
            integrity: svc.integrity,
            has_ingress: svc.has_ingress,
            egress: &svc.egress,
            mounts: &svc.mounts,
            secrets: &svc.secrets,
        });
    }
    actors
}

fn has_valid_override(
    grant: Option<&OverrideGrant>,
    expected_hash: &str,
    now_epoch_s: u64,
    required_egress: &EgressClass,
    override_sig_valid: bool,
) -> bool {
    let Some(g) = grant else {
        return false;
    };
    override_sig_valid
        && g.spec_hash == expected_hash
        && now_epoch_s < g.expires_at
        && !g.reason.is_empty()
        && !g.principal.is_empty()
        && &g.target_egress == required_egress
}

fn check_valid_id(kind: &'static str, id: &str, reasons: &mut Vec<DenyReason>) {
    if validate_id(id).is_err() {
        reasons.push(DenyReason::InvalidId(kind, id.to_owned()));
    }
}

fn check_well_formed<'a>(
    spec: &'a SystemSpec,
    actors: &[ActorView<'a>],
    reasons: &mut Vec<DenyReason>,
) -> (HashMap<&'a str, &'a VolumeSpec>, HashSet<&'a str>) {
    let mut actor_ids = HashSet::new();
    for a in actors {
        if a.id.is_empty() {
            reasons.push(DenyReason::EmptyId("actor"));
        } else {
            check_valid_id("actor", a.id, reasons);
            if !actor_ids.insert(a.id) {
                reasons.push(DenyReason::DuplicateActorId(a.id.to_owned()));
            }
        }
        if let EgressClass::Restricted { policy_id } = a.egress {
            check_valid_id("policy", policy_id, reasons);
        }
    }

    let mut volumes = HashMap::new();
    for v in &spec.volumes {
        if v.id.is_empty() {
            reasons.push(DenyReason::EmptyId("volume"));
        } else {
            check_valid_id("volume", &v.id, reasons);
            if volumes.insert(v.id.as_str(), v).is_some() {
                reasons.push(DenyReason::DuplicateVolumeId(v.id.clone()));
            }
        }
    }

    let mut secrets = HashSet::new();
    for s in &spec.secrets {
        if s.id.is_empty() {
            reasons.push(DenyReason::EmptyId("secret"));
        } else {
            check_valid_id("secret", &s.id, reasons);
            if !secrets.insert(s.id.as_str()) {
                reasons.push(DenyReason::DuplicateSecretId(s.id.clone()));
            }
        }
    }

    for a in actors {
        for m in a.mounts {
            check_valid_id("volume", &m.volume_id, reasons);
            if let Some(branch_id) = &m.branch_id {
                check_valid_id("branch", branch_id, reasons);
            }
            if !volumes.contains_key(m.volume_id.as_str()) {
                reasons.push(DenyReason::UnknownVolume(m.volume_id.clone()));
            }
        }
        for s in a.secrets {
            check_valid_id("secret", s, reasons);
            if !secrets.contains(s.as_str()) {
                reasons.push(DenyReason::UnknownSecret(s.clone()));
            }
        }
    }

    for lease in &spec.active_leases {
        check_valid_id("volume", &lease.volume_id, reasons);
        check_valid_id("lease_holder", &lease.holder, reasons);
        if let Some(branch_id) = &lease.branch_id {
            check_valid_id("branch", branch_id, reasons);
        }
        if !volumes.contains_key(lease.volume_id.as_str()) {
            reasons.push(DenyReason::UnknownVolume(lease.volume_id.clone()));
        }
    }

    for pipe in &spec.pipes {
        check_valid_id("pipe_from", &pipe.from, reasons);
        check_valid_id("pipe_to", &pipe.to, reasons);
        if !actor_ids.contains(pipe.from.as_str()) {
            reasons.push(DenyReason::UnknownPipeActor(pipe.from.clone()));
        }
        if !actor_ids.contains(pipe.to.as_str()) {
            reasons.push(DenyReason::UnknownPipeActor(pipe.to.clone()));
        }
    }

    for policy_id in &spec.allowed_restricted_tainted_policies {
        check_valid_id("policy", policy_id, reasons);
    }

    if let Some(grant) = &spec.override_grant
        && let EgressClass::Restricted { policy_id } = &grant.target_egress
    {
        check_valid_id("policy", policy_id, reasons);
    }

    if let Some(sg) = &spec.session_grant {
        check_valid_id("session", &sg.session_id, reasons);
        if let Some(pid) = &sg.allowed_egress_policy {
            check_valid_id("policy", pid, reasons);
        }
        for vol_id in &sg.attached_volumes {
            check_valid_id("volume", vol_id, reasons);
        }
        for sec_id in &sg.allowed_secrets {
            check_valid_id("secret", sec_id, reasons);
        }
    }

    (volumes, actor_ids)
}

fn check_exclusivity(
    spec: &SystemSpec,
    volumes: &HashMap<&str, &VolumeSpec>,
    reasons: &mut Vec<DenyReason>,
) {
    // Active leases must respect volume mode invariants.
    for lease in &spec.active_leases {
        if let Some(vol) = volumes.get(lease.volume_id.as_str())
            && vol.mode == VolumeMode::Branchable
            && matches!(lease.kind, LeaseKind::Permanent | LeaseKind::Maint)
        {
            reasons.push(DenyReason::InvalidLeaseOnBranchable {
                volume_id: lease.volume_id.clone(),
            });
        }
    }

    // Permanent services cannot mount branchable volumes writable and must respect active leases
    // (ignoring a service's own Permanent lease when `lease.holder == svc.id`).
    for svc in &spec.services {
        for m in &svc.mounts {
            if let Some(vol) = volumes.get(m.volume_id.as_str()) {
                check_mount_mode(m, vol, reasons);
                if m.intent.is_writable() && vol.mode == VolumeMode::Branchable {
                    reasons.push(DenyReason::PermanentWritableOnBranchable {
                        service_id: svc.id.clone(),
                        volume_id: m.volume_id.clone(),
                    });
                }
            }
            check_mount_against_leases(m, &spec.active_leases, Some(&svc.id), reasons);
        }
    }

    // Proposed workspace mounts: mode checks + lease conflicts.
    for m in &spec.workspace.mounts {
        if let Some(vol) = volumes.get(m.volume_id.as_str()) {
            check_mount_mode(m, vol, reasons);
        }
        check_mount_against_leases(m, &spec.active_leases, None, reasons);
    }

    // System-wide duplicate writable mounts across workspace and all services.
    let all_mounts: Vec<&MountSpec> = spec
        .workspace
        .mounts
        .iter()
        .chain(spec.services.iter().flat_map(|s| s.mounts.iter()))
        .collect();
    for i in 0..all_mounts.len() {
        for j in (i + 1)..all_mounts.len() {
            if writable_mounts_conflict(all_mounts[i], all_mounts[j]) {
                reasons.push(DenyReason::DuplicateWritableMount {
                    volume_id: all_mounts[i].volume_id.clone(),
                });
            }
        }
    }
}

fn check_mount_mode(m: &MountSpec, vol: &VolumeSpec, reasons: &mut Vec<DenyReason>) {
    match (m.intent, vol.mode) {
        (MountIntent::BranchCommit, VolumeMode::Exclusive) => {
            reasons.push(DenyReason::BranchCommitOnExclusive {
                volume_id: m.volume_id.clone(),
            });
        }
        (MountIntent::ExclusiveMaintenance, VolumeMode::Branchable) => {
            reasons.push(DenyReason::ExclusiveMaintOnBranchable {
                volume_id: m.volume_id.clone(),
            });
        }
        _ => {}
    }
}

fn check_mount_against_leases(
    m: &MountSpec,
    leases: &[ActiveLease],
    self_permanent_holder: Option<&str>,
    reasons: &mut Vec<DenyReason>,
) {
    for lease in leases {
        if let Some(holder) = self_permanent_holder
            && lease.kind == LeaseKind::Permanent
            && lease.holder == holder
        {
            continue;
        }
        if lease.volume_id != m.volume_id {
            continue;
        }
        match m.intent {
            MountIntent::ExclusiveMaintenance | MountIntent::Output => {
                reasons.push(DenyReason::ExclusiveLeaseConflict {
                    volume_id: m.volume_id.clone(),
                    holder: lease.holder.clone(),
                });
            }
            MountIntent::BranchCommit => {
                let conflict = matches!(lease.kind, LeaseKind::Permanent | LeaseKind::Maint)
                    || (lease.kind == LeaseKind::Branch && lease.branch_id == m.branch_id);
                if conflict {
                    reasons.push(DenyReason::BranchLeaseConflict {
                        volume_id: m.volume_id.clone(),
                        holder: lease.holder.clone(),
                    });
                }
            }
            MountIntent::Ro | MountIntent::ForkDiscard => {}
        }
    }
}

fn writable_mounts_conflict(a: &MountSpec, b: &MountSpec) -> bool {
    if !a.intent.is_writable() || !b.intent.is_writable() || a.volume_id != b.volume_id {
        return false;
    }
    matches!(
        a.intent,
        MountIntent::ExclusiveMaintenance | MountIntent::Output
    ) || matches!(
        b.intent,
        MountIntent::ExclusiveMaintenance | MountIntent::Output
    ) || a.branch_id == b.branch_id
}

#[derive(Default, Clone, Copy)]
struct TaintLabel {
    untrusted: bool,
    sensitive: bool,
    reachable: bool,
}

fn has_valid_session_restricted(
    grant: Option<&SessionGrant>,
    now_epoch_s: u64,
    ws_id: &str,
    actor_id: &str,
    policy_id: &str,
) -> bool {
    let Some(sg) = grant else {
        return false;
    };
    !sg.is_worker
        && actor_id == ws_id
        && now_epoch_s < sg.expires_at
        && sg.allowed_egress_policy.as_deref() == Some(policy_id)
}

fn check_session_grant(spec: &SystemSpec, reasons: &mut Vec<DenyReason>) {
    let Some(sg) = &spec.session_grant else {
        return;
    };
    if spec.now_epoch_s >= sg.expires_at {
        reasons.push(DenyReason::SessionExpired {
            session_id: sg.session_id.clone(),
        });
    }
    for m in &spec.workspace.mounts {
        if !sg.attached_volumes.iter().any(|v| v == &m.volume_id) {
            reasons.push(DenyReason::SessionVolumeNotAttached {
                session_id: sg.session_id.clone(),
                volume_id: m.volume_id.clone(),
            });
        }
    }
    for s in &spec.workspace.secrets {
        if sg.is_worker || !sg.allowed_secrets.iter().any(|allowed| allowed == s) {
            reasons.push(DenyReason::SessionSecretNotAllowed {
                session_id: sg.session_id.clone(),
                secret_id: s.clone(),
            });
        }
    }
    match &spec.workspace.egress {
        EgressClass::None => {}
        EgressClass::Unrestricted => {
            reasons.push(DenyReason::SessionUnrestrictedEgressForbidden {
                session_id: sg.session_id.clone(),
            });
        }
        EgressClass::Restricted { policy_id } => {
            if sg.is_worker {
                reasons.push(DenyReason::SessionWorkerEgressForbidden {
                    session_id: sg.session_id.clone(),
                });
            } else if sg.allowed_egress_policy.as_deref() != Some(policy_id.as_str()) {
                reasons.push(DenyReason::SessionEgressPolicyMismatch {
                    session_id: sg.session_id.clone(),
                    policy_id: policy_id.clone(),
                });
            }
        }
    }
}

fn check_anti_exfiltration(
    spec: &SystemSpec,
    actors: &[ActorView<'_>],
    computed_hash: &str,
    override_sig_valid: bool,
    reasons: &mut Vec<DenyReason>,
) -> bool {
    let mut act_labels: HashMap<&str, TaintLabel> = HashMap::new();
    for a in actors {
        act_labels.insert(
            a.id,
            TaintLabel {
                untrusted: a.integrity == Integrity::Untrusted
                    || a.has_ingress
                    || *a.egress == EgressClass::Unrestricted,
                sensitive: !a.secrets.is_empty(),
                reachable: a.id == spec.workspace.id.as_str(),
            },
        );
    }

    let mut vol_labels: HashMap<&str, TaintLabel> = HashMap::new();
    for v in &spec.volumes {
        vol_labels.insert(
            v.id.as_str(),
            TaintLabel {
                untrusted: v.integrity == Integrity::Untrusted,
                sensitive: v.sensitivity == Sensitivity::Sensitive,
                reachable: false,
            },
        );
    }

    let steps = actors.len() + spec.volumes.len();
    for _ in 0..steps {
        // 1. Volume -> Actor (reads) and Actor -> Volume (persistent writes).
        for a in actors {
            let mut al = act_labels.get(a.id).copied().unwrap_or_default();
            for m in a.mounts {
                if let Some(vl) = vol_labels.get_mut(m.volume_id.as_str()) {
                    if m.intent.reads_volume() {
                        al.untrusted |= vl.untrusted;
                        al.sensitive |= vl.sensitive;
                        al.reachable |= vl.reachable;
                    }
                    if m.intent.writes_persistent_volume() {
                        vl.untrusted |= al.untrusted;
                        vl.sensitive |= al.sensitive;
                        vl.reachable |= al.reachable;
                    }
                }
            }
            act_labels.insert(a.id, al);
        }

        // All active leases (Permanent, Maint, Branch) propagate bidirectional taint
        // between lease holder and leased volume.
        for lease in &spec.active_leases {
            if let (Some(&al_cur), Some(&vl_cur)) = (
                act_labels.get(lease.holder.as_str()),
                vol_labels.get(lease.volume_id.as_str()),
            ) {
                let merged = TaintLabel {
                    untrusted: al_cur.untrusted || vl_cur.untrusted,
                    sensitive: al_cur.sensitive || vl_cur.sensitive,
                    reachable: al_cur.reachable || vl_cur.reachable,
                };
                act_labels.insert(lease.holder.as_str(), merged);
                vol_labels.insert(lease.volume_id.as_str(), merged);
            }
        }

        // 2. Actor <-> Actor bidirectional vsock pipes.
        for pipe in &spec.pipes {
            if let (Some(&from_l), Some(&to_l)) = (
                act_labels.get(pipe.from.as_str()),
                act_labels.get(pipe.to.as_str()),
            ) {
                let merged = TaintLabel {
                    untrusted: from_l.untrusted || to_l.untrusted,
                    sensitive: from_l.sensitive || to_l.sensitive,
                    reachable: from_l.reachable || to_l.reachable,
                };
                act_labels.insert(pipe.from.as_str(), merged);
                act_labels.insert(pipe.to.as_str(), merged);
            }
        }
    }

    // 3. Enforce anti-exfiltration policy on every actor reachable from the workspace.
    for a in actors {
        let lbl = act_labels.get(a.id).copied().unwrap_or_default();
        if !(lbl.reachable && lbl.untrusted && lbl.sensitive) {
            continue;
        }

        if a.has_ingress
            && !has_valid_override(
                spec.override_grant.as_ref(),
                computed_hash,
                spec.now_epoch_s,
                &EgressClass::Unrestricted,
                override_sig_valid,
            )
        {
            reasons.push(DenyReason::ExfiltrationViaIngress {
                actor_id: a.id.to_owned(),
            });
        }

        match a.egress {
            EgressClass::None => {}
            EgressClass::Unrestricted => {
                if !has_valid_override(
                    spec.override_grant.as_ref(),
                    computed_hash,
                    spec.now_epoch_s,
                    &EgressClass::Unrestricted,
                    override_sig_valid,
                ) {
                    reasons.push(DenyReason::ExfiltrationUnrestrictedEgress {
                        actor_id: a.id.to_owned(),
                    });
                }
            }
            EgressClass::Restricted { policy_id } => {
                let opted_in = spec
                    .allowed_restricted_tainted_policies
                    .iter()
                    .any(|p| p == policy_id);
                let overridden = has_valid_override(
                    spec.override_grant.as_ref(),
                    computed_hash,
                    spec.now_epoch_s,
                    a.egress,
                    override_sig_valid,
                );
                let session_ok = has_valid_session_restricted(
                    spec.session_grant.as_ref(),
                    spec.now_epoch_s,
                    &spec.workspace.id,
                    a.id,
                    policy_id,
                );
                if !opted_in && !overridden && !session_ok {
                    reasons.push(DenyReason::ExfiltrationRestrictedEgressNotOptedIn {
                        actor_id: a.id.to_owned(),
                        policy_id: policy_id.clone(),
                    });
                }
            }
        }
    }

    act_labels
        .get(spec.workspace.id.as_str())
        .map(|l| l.untrusted)
        .unwrap_or(spec.workspace.integrity == Integrity::Untrusted)
}

/// Pure, zero-I/O Gatekeeper admission decision core with out-of-band trusted override keys.
pub fn admit_workspace_with_keys(
    spec: &SystemSpec,
    trusted_pubkeys: &[[u8; 32]],
) -> AdmissionDecision {
    let computed_hash = spec_hash(spec);
    let actors = collect_actors(spec);
    let mut reasons = Vec::new();
    let override_sig_valid = spec
        .override_grant
        .as_ref()
        .is_some_and(|grant| verify_override_grant(grant, trusted_pubkeys));

    let (volumes, _actor_ids) = check_well_formed(spec, &actors, &mut reasons);
    check_exclusivity(spec, &volumes, &mut reasons);
    check_session_grant(spec, &mut reasons);
    let workspace_untrusted = check_anti_exfiltration(
        spec,
        &actors,
        &computed_hash,
        override_sig_valid,
        &mut reasons,
    );

    AdmissionDecision {
        admitted: reasons.is_empty(),
        reasons,
        spec_hash: computed_hash,
        workspace_untrusted,
    }
}

/// Pure, zero-I/O Gatekeeper admission decision core.
/// Supplies empty trusted override keys (`&[]`) and therefore fails closed on every override.
pub fn admit_workspace(spec: &SystemSpec) -> AdmissionDecision {
    admit_workspace_with_keys(spec, &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        PipeSpec, SecretSpec, ServiceSpec, WorkspaceReq, canonical_json, sign_override_grant,
    };
    use crate::persist::decode_hex_array;

    const TRUSTED_SK: [u8; 32] = [0x11; 32];
    const UNTRUSTED_SK: [u8; 32] = [0x22; 32];

    fn pubkey_for(sk: &[u8; 32]) -> [u8; 32] {
        let dummy = sign_override_grant(
            OverrideGrant {
                spec_hash: String::new(),
                target_egress: EgressClass::None,
                expires_at: 0,
                reason: String::new(),
                principal: String::new(),
                signer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            },
            sk,
        );
        decode_hex_array::<32>(&dummy.signer_pubkey_hex).expect("valid hex pubkey")
    }

    fn signed_override(
        spec_hash: String,
        target_egress: EgressClass,
        expires_at: u64,
        reason: &str,
        principal: &str,
        sk: &[u8; 32],
    ) -> OverrideGrant {
        sign_override_grant(
            OverrideGrant {
                spec_hash,
                target_egress,
                expires_at,
                reason: reason.into(),
                principal: principal.into(),
                signer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            },
            sk,
        )
    }

    fn base_spec() -> SystemSpec {
        SystemSpec {
            volumes: vec![
                VolumeSpec {
                    id: "pg-data".into(),
                    mode: VolumeMode::Exclusive,
                    sensitivity: Sensitivity::Sensitive,
                    integrity: Integrity::Trusted,
                },
                VolumeSpec {
                    id: "repo".into(),
                    mode: VolumeMode::Branchable,
                    sensitivity: Sensitivity::Public,
                    integrity: Integrity::Trusted,
                },
            ],
            secrets: vec![SecretSpec {
                id: "api-key".into(),
            }],
            services: vec![],
            pipes: vec![],
            active_leases: vec![],
            allowed_restricted_tainted_policies: vec![],
            workspace: WorkspaceReq {
                id: "ws-1".into(),
                integrity: Integrity::Untrusted,
                egress: EgressClass::None,
                mounts: vec![MountSpec {
                    volume_id: "pg-data".into(),
                    intent: MountIntent::ForkDiscard,
                    branch_id: None,
                }],
                secrets: vec!["api-key".into()],
            },
            now_epoch_s: 1_700_000_000,
            override_grant: None,
            session_grant: None,
        }
    }

    #[test]
    fn canonical_json_sorts_nested_keys() {
        let v = serde_json::json!({ "z": 1, "a": { "d": true, "b": false } });
        let s = canonical_json(&v).unwrap();
        assert_eq!(s, r#"{"a":{"b":false,"d":true},"z":1}"#);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let bad = r#"{"workspace":{"id":"ws","bogus":1}}"#;
        assert!(serde_json::from_str::<SystemSpec>(bad).is_err());

        let bad_egress = r#"{"kind":"none","extra":"nope"}"#;
        assert!(serde_json::from_str::<EgressClass>(bad_egress).is_err());
    }

    #[test]
    fn expired_override_is_denied() {
        let mut spec = base_spec();
        spec.workspace.egress = EgressClass::Unrestricted;
        let h = spec_hash(&spec);
        spec.override_grant = Some(signed_override(
            h,
            EgressClass::Unrestricted,
            spec.now_epoch_s, // boundary: expired at expires_at
            "emergency debug",
            "human",
            &TRUSTED_SK,
        ));
        let trusted = [pubkey_for(&TRUSTED_SK)];
        let decision = admit_workspace_with_keys(&spec, &trusted);
        assert!(!decision.admitted);
        assert!(
            decision
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::ExfiltrationUnrestrictedEgress { .. }))
        );
    }

    #[test]
    fn valid_signed_override_admits_with_trusted_key() {
        let mut spec = base_spec();
        spec.workspace.egress = EgressClass::Unrestricted;
        let h = spec_hash(&spec);
        spec.override_grant = Some(signed_override(
            h,
            EgressClass::Unrestricted,
            spec.now_epoch_s + 300,
            "human approved hotfix",
            "adrian@local-tty",
            &TRUSTED_SK,
        ));
        let trusted = [pubkey_for(&TRUSTED_SK)];
        let decision = admit_workspace_with_keys(&spec, &trusted);
        assert!(
            decision.admitted,
            "unexpected denial: {:?}",
            decision.reasons
        );
    }

    #[test]
    fn override_fails_closed_with_empty_trusted_keys() {
        let mut spec = base_spec();
        spec.workspace.egress = EgressClass::Unrestricted;
        let h = spec_hash(&spec);
        spec.override_grant = Some(signed_override(
            h,
            EgressClass::Unrestricted,
            spec.now_epoch_s + 300,
            "human approved hotfix",
            "adrian@local-tty",
            &TRUSTED_SK,
        ));
        assert!(!admit_workspace(&spec).admitted);
        assert!(!admit_workspace_with_keys(&spec, &[]).admitted);
    }

    #[test]
    fn forged_override_signature_is_denied() {
        let mut spec = base_spec();
        spec.workspace.egress = EgressClass::Unrestricted;
        let h = spec_hash(&spec);
        let mut grant = signed_override(
            h,
            EgressClass::Unrestricted,
            spec.now_epoch_s + 300,
            "forged attempt",
            "adrian@local-tty",
            &TRUSTED_SK,
        );
        // Flip the first hex character of the signature.
        let flipped = if grant.signature_hex.starts_with('0') {
            format!("1{}", &grant.signature_hex[1..])
        } else {
            format!("0{}", &grant.signature_hex[1..])
        };
        grant.signature_hex = flipped;
        spec.override_grant = Some(grant);

        let trusted = [pubkey_for(&TRUSTED_SK)];
        let decision = admit_workspace_with_keys(&spec, &trusted);
        assert!(!decision.admitted);
        assert!(
            decision
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::ExfiltrationUnrestrictedEgress { .. }))
        );
    }

    #[test]
    fn untrusted_signer_pubkey_is_denied() {
        let mut spec = base_spec();
        spec.workspace.egress = EgressClass::Unrestricted;
        let h = spec_hash(&spec);
        spec.override_grant = Some(signed_override(
            h,
            EgressClass::Unrestricted,
            spec.now_epoch_s + 300,
            "attacker self-signed override",
            "attacker",
            &UNTRUSTED_SK,
        ));
        let trusted = [pubkey_for(&TRUSTED_SK)];
        let decision = admit_workspace_with_keys(&spec, &trusted);
        assert!(!decision.admitted);
        assert!(
            decision
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::ExfiltrationUnrestrictedEgress { .. }))
        );
    }

    #[test]
    fn field_tamper_replay_override_is_denied() {
        let mut spec = base_spec();
        spec.workspace.egress = EgressClass::Unrestricted;
        let h = spec_hash(&spec);
        let valid = signed_override(
            h,
            EgressClass::Unrestricted,
            spec.now_epoch_s + 300,
            "approved reason",
            "adrian@local-tty",
            &TRUSTED_SK,
        );
        let trusted = [pubkey_for(&TRUSTED_SK)];

        // Tamper reason
        let mut tampered_reason = valid.clone();
        tampered_reason.reason = "different reason".into();
        spec.override_grant = Some(tampered_reason);
        assert!(!admit_workspace_with_keys(&spec, &trusted).admitted);

        // Tamper expires_at (replay window extension)
        let mut tampered_exp = valid.clone();
        tampered_exp.expires_at += 3600;
        spec.override_grant = Some(tampered_exp);
        assert!(!admit_workspace_with_keys(&spec, &trusted).admitted);

        // Tamper principal
        let mut tampered_principal = valid.clone();
        tampered_principal.principal = "other-human".into();
        spec.override_grant = Some(tampered_principal);
        assert!(!admit_workspace_with_keys(&spec, &trusted).admitted);

        // Tamper target_egress (signed for restricted, replayed for unrestricted)
        let signed_restricted = signed_override(
            spec_hash(&spec),
            EgressClass::Restricted {
                policy_id: "github-api-ro".into(),
            },
            spec.now_epoch_s + 300,
            "restricted only",
            "adrian@local-tty",
            &TRUSTED_SK,
        );
        let mut replayed_egress = signed_restricted;
        replayed_egress.target_egress = EgressClass::Unrestricted;
        spec.override_grant = Some(replayed_egress);
        assert!(!admit_workspace_with_keys(&spec, &trusted).admitted);
    }

    #[test]
    fn override_never_bypasses_exclusivity() {
        let mut spec = base_spec();
        spec.workspace.egress = EgressClass::Unrestricted;
        spec.workspace.mounts = vec![MountSpec {
            volume_id: "pg-data".into(),
            intent: MountIntent::ExclusiveMaintenance,
            branch_id: None,
        }];
        spec.active_leases.push(ActiveLease {
            volume_id: "pg-data".into(),
            holder: "postgres".into(),
            kind: LeaseKind::Permanent,
            branch_id: None,
        });
        let h = spec_hash(&spec);
        spec.override_grant = Some(signed_override(
            h,
            EgressClass::Unrestricted,
            spec.now_epoch_s + 300,
            "override egress only",
            "human",
            &TRUSTED_SK,
        ));
        let trusted = [pubkey_for(&TRUSTED_SK)];
        let decision = admit_workspace_with_keys(&spec, &trusted);
        assert!(!decision.admitted);
        assert!(
            decision
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::ExclusiveLeaseConflict { .. }))
        );
    }

    #[test]
    fn unrestricted_egress_taints_trusted_actor_untrusted() {
        let mut spec = base_spec();
        spec.workspace.integrity = Integrity::Trusted;
        spec.workspace.egress = EgressClass::Unrestricted;
        // Trusted actor with sensitive volume/secret + unrestricted egress must be denied
        // because unrestricted egress taints `untrusted = true`.
        let decision = admit_workspace(&spec);
        assert!(!decision.admitted);
        assert!(
            decision
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::ExfiltrationUnrestrictedEgress { .. }))
        );
    }

    #[test]
    fn service_vs_service_and_service_vs_workspace_writable_mount_conflicts_denied() {
        // Service vs service writable conflict on exclusive volume
        let mut spec = base_spec();
        spec.workspace.mounts = vec![];
        spec.workspace.secrets = vec![];
        spec.services = vec![
            ServiceSpec {
                id: "svc-a".into(),
                integrity: Integrity::Trusted,
                has_ingress: false,
                egress: EgressClass::None,
                mounts: vec![MountSpec {
                    volume_id: "pg-data".into(),
                    intent: MountIntent::Output,
                    branch_id: None,
                }],
                secrets: vec![],
            },
            ServiceSpec {
                id: "svc-b".into(),
                integrity: Integrity::Trusted,
                has_ingress: false,
                egress: EgressClass::None,
                mounts: vec![MountSpec {
                    volume_id: "pg-data".into(),
                    intent: MountIntent::Output,
                    branch_id: None,
                }],
                secrets: vec![],
            },
        ];
        let decision = admit_workspace(&spec);
        assert!(!decision.admitted);
        assert!(
            decision
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::DuplicateWritableMount { .. }))
        );

        // Service vs workspace writable conflict on exclusive volume
        spec.services.pop();
        spec.workspace.mounts = vec![MountSpec {
            volume_id: "pg-data".into(),
            intent: MountIntent::ExclusiveMaintenance,
            branch_id: None,
        }];
        let decision2 = admit_workspace(&spec);
        assert!(!decision2.admitted);
        assert!(
            decision2
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::DuplicateWritableMount { .. }))
        );
    }

    #[test]
    fn service_writable_mount_lease_checks_ignore_only_own_permanent_lease() {
        let mut spec = base_spec();
        spec.workspace.mounts = vec![];
        spec.workspace.secrets = vec![];
        spec.services = vec![ServiceSpec {
            id: "postgres".into(),
            integrity: Integrity::Trusted,
            has_ingress: false,
            egress: EgressClass::None,
            mounts: vec![MountSpec {
                volume_id: "pg-data".into(),
                intent: MountIntent::Output,
                branch_id: None,
            }],
            secrets: vec![],
        }];

        // Own Permanent lease is allowed.
        spec.active_leases = vec![ActiveLease {
            volume_id: "pg-data".into(),
            holder: "postgres".into(),
            kind: LeaseKind::Permanent,
            branch_id: None,
        }];
        let own_perm = admit_workspace(&spec);
        assert!(
            own_perm.admitted,
            "unexpected denial: {:?}",
            own_perm.reasons
        );

        // Another holder's Permanent lease must be denied.
        spec.active_leases[0].holder = "other-db".into();
        let other_perm = admit_workspace(&spec);
        assert!(!other_perm.admitted);
        assert!(
            other_perm
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::ExclusiveLeaseConflict { .. }))
        );

        // Even own Maint lease must NOT be ignored.
        spec.active_leases[0].holder = "postgres".into();
        spec.active_leases[0].kind = LeaseKind::Maint;
        let own_maint = admit_workspace(&spec);
        assert!(!own_maint.admitted);
        assert!(
            own_maint
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::ExclusiveLeaseConflict { .. }))
        );
    }

    #[test]
    fn maint_and_branch_leases_propagate_bidirectional_taint() {
        for (vol_id, kind) in [("pg-data", LeaseKind::Maint), ("repo", LeaseKind::Branch)] {
            let mut spec = base_spec();
            spec.volumes[1].sensitivity = Sensitivity::Sensitive;
            spec.workspace.integrity = Integrity::Untrusted;
            spec.workspace.egress = EgressClass::None;
            spec.workspace.mounts = vec![MountSpec {
                volume_id: vol_id.into(),
                intent: MountIntent::Ro,
                branch_id: None,
            }];
            spec.services = vec![ServiceSpec {
                id: "leaker".into(),
                integrity: Integrity::Trusted,
                has_ingress: false,
                egress: EgressClass::Unrestricted,
                mounts: vec![],
                secrets: vec![],
            }];
            // Workspace holds an active Maint/Branch lease on the volume AND `leaker`
            // also holds a lease or reads the volume, bridging reachability + sensitivity + untrusted.
            spec.active_leases = vec![
                ActiveLease {
                    volume_id: vol_id.into(),
                    holder: "ws-1".into(),
                    kind,
                    branch_id: Some("b1".into()),
                },
                ActiveLease {
                    volume_id: vol_id.into(),
                    holder: "leaker".into(),
                    kind,
                    branch_id: Some("b2".into()),
                },
            ];
            let decision = admit_workspace(&spec);
            assert!(!decision.admitted);
            assert!(
                decision.reasons.iter().any(|r| matches!(
                    r,
                    DenyReason::ExfiltrationUnrestrictedEgress { actor_id } if actor_id == "leaker"
                )),
                "expected ExfiltrationUnrestrictedEgress for leaker under {kind:?}, got {:?}",
                decision.reasons
            );
        }
    }

    #[test]
    fn exclusive_maint_on_branchable_is_denied() {
        let mut spec = base_spec();
        spec.workspace.mounts = vec![MountSpec {
            volume_id: "repo".into(),
            intent: MountIntent::ExclusiveMaintenance,
            branch_id: None,
        }];
        let decision = admit_workspace(&spec);
        assert!(!decision.admitted);
        assert!(
            decision
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::ExclusiveMaintOnBranchable { .. }))
        );
    }

    #[test]
    fn duplicate_writable_branch_mount_is_denied() {
        let mut spec = base_spec();
        spec.workspace.mounts = vec![
            MountSpec {
                volume_id: "repo".into(),
                intent: MountIntent::BranchCommit,
                branch_id: Some("b1".into()),
            },
            MountSpec {
                volume_id: "repo".into(),
                intent: MountIntent::BranchCommit,
                branch_id: Some("b1".into()),
            },
        ];
        let decision = admit_workspace(&spec);
        assert!(!decision.admitted);
        assert!(
            decision
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::DuplicateWritableMount { .. }))
        );
    }

    #[test]
    fn ingress_pipe_taint_is_denied() {
        let mut spec = base_spec();
        spec.workspace.integrity = Integrity::Trusted;
        spec.services.push(ServiceSpec {
            id: "web".into(),
            integrity: Integrity::Trusted,
            has_ingress: true,
            egress: EgressClass::None,
            mounts: vec![],
            secrets: vec![],
        });
        spec.pipes.push(PipeSpec {
            from: "ws-1".into(),
            to: "web".into(),
        });
        let decision = admit_workspace(&spec);
        assert!(!decision.admitted);
        assert!(
            decision
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::ExfiltrationViaIngress { .. }))
        );
    }

    #[test]
    fn store_and_forward_volume_laundering_is_denied() {
        let mut spec = base_spec();
        spec.volumes.push(VolumeSpec {
            id: "handoff".into(),
            mode: VolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Trusted,
        });
        spec.workspace.mounts = vec![MountSpec {
            volume_id: "handoff".into(),
            intent: MountIntent::BranchCommit,
            branch_id: Some("b1".into()),
        }];
        spec.services.push(ServiceSpec {
            id: "exporter".into(),
            integrity: Integrity::Trusted,
            has_ingress: false,
            egress: EgressClass::Unrestricted,
            mounts: vec![MountSpec {
                volume_id: "handoff".into(),
                intent: MountIntent::Ro,
                branch_id: None,
            }],
            secrets: vec![],
        });
        let decision = admit_workspace(&spec);
        assert!(!decision.admitted);
        assert!(
            decision
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::ExfiltrationUnrestrictedEgress { .. }))
        );
    }

    #[test]
    fn path_traversal_ids_are_rejected_across_all_spec_fields() {
        let evil = "../escape";

        // 1. workspace.id
        let mut ws_spec = base_spec();
        ws_spec.workspace.id = evil.into();
        let d = admit_workspace(&ws_spec);
        assert!(!d.admitted);
        assert!(
            d.reasons
                .contains(&DenyReason::InvalidId("actor", evil.into())),
            "expected InvalidId for workspace.id, got {:?}",
            d.reasons
        );

        // 2. volume.id
        let mut vol_spec = base_spec();
        vol_spec.volumes[0].id = evil.into();
        vol_spec.workspace.mounts[0].volume_id = evil.into();
        let d = admit_workspace(&vol_spec);
        assert!(!d.admitted);
        assert!(
            d.reasons
                .contains(&DenyReason::InvalidId("volume", evil.into())),
            "expected InvalidId for volume.id, got {:?}",
            d.reasons
        );

        // 3. mount branch_id
        let mut branch_spec = base_spec();
        branch_spec.workspace.mounts = vec![MountSpec {
            volume_id: "repo".into(),
            intent: MountIntent::BranchCommit,
            branch_id: Some(evil.into()),
        }];
        let d = admit_workspace(&branch_spec);
        assert!(!d.admitted);
        assert!(
            d.reasons
                .contains(&DenyReason::InvalidId("branch", evil.into())),
            "expected InvalidId for branch_id, got {:?}",
            d.reasons
        );

        // 4. secret.id
        let mut sec_spec = base_spec();
        sec_spec.secrets[0].id = evil.into();
        sec_spec.workspace.secrets = vec![evil.into()];
        let d = admit_workspace(&sec_spec);
        assert!(!d.admitted);
        assert!(
            d.reasons
                .contains(&DenyReason::InvalidId("secret", evil.into())),
            "expected InvalidId for secret.id, got {:?}",
            d.reasons
        );

        // 5. service.id
        let mut svc_spec = base_spec();
        svc_spec.services.push(ServiceSpec {
            id: evil.into(),
            integrity: Integrity::Trusted,
            has_ingress: false,
            egress: EgressClass::None,
            mounts: vec![],
            secrets: vec![],
        });
        let d = admit_workspace(&svc_spec);
        assert!(!d.admitted);
        assert!(
            d.reasons
                .contains(&DenyReason::InvalidId("actor", evil.into())),
            "expected InvalidId for service.id, got {:?}",
            d.reasons
        );

        // 6. policy_id (workspace restricted egress, allowed_restricted_tainted_policies, override target_egress)
        let mut pol_spec = base_spec();
        pol_spec.allowed_restricted_tainted_policies = vec![evil.into()];
        pol_spec.workspace.egress = EgressClass::Restricted {
            policy_id: evil.into(),
        };
        let d = admit_workspace(&pol_spec);
        assert!(!d.admitted);
        assert!(
            d.reasons
                .contains(&DenyReason::InvalidId("policy", evil.into())),
            "expected InvalidId for policy_id, got {:?}",
            d.reasons
        );

        let mut ovr_pol_spec = base_spec();
        ovr_pol_spec.workspace.integrity = Integrity::Trusted;
        ovr_pol_spec.workspace.secrets = vec![];
        ovr_pol_spec.workspace.mounts = vec![];
        ovr_pol_spec.override_grant = Some(signed_override(
            spec_hash(&ovr_pol_spec),
            EgressClass::Restricted {
                policy_id: evil.into(),
            },
            ovr_pol_spec.now_epoch_s + 300,
            "evil policy_id in override",
            "human",
            &TRUSTED_SK,
        ));
        let trusted = [pubkey_for(&TRUSTED_SK)];
        let d = admit_workspace_with_keys(&ovr_pol_spec, &trusted);
        assert!(!d.admitted);
        assert!(
            d.reasons
                .contains(&DenyReason::InvalidId("policy", evil.into())),
            "expected InvalidId for override target_egress policy_id, got {:?}",
            d.reasons
        );

        // 7. active_lease holder and branch_id
        let mut lease_spec = base_spec();
        lease_spec.active_leases.push(ActiveLease {
            volume_id: "repo".into(),
            holder: evil.into(),
            kind: LeaseKind::Branch,
            branch_id: Some("b-ok".into()),
        });
        let d = admit_workspace(&lease_spec);
        assert!(!d.admitted);
        assert!(
            d.reasons
                .contains(&DenyReason::InvalidId("lease_holder", evil.into())),
            "expected InvalidId for active_lease.holder, got {:?}",
            d.reasons
        );

        let mut lease_branch_spec = base_spec();
        lease_branch_spec.active_leases.push(ActiveLease {
            volume_id: "repo".into(),
            holder: "other-ws".into(),
            kind: LeaseKind::Branch,
            branch_id: Some(evil.into()),
        });
        let d = admit_workspace(&lease_branch_spec);
        assert!(!d.admitted);
        assert!(
            d.reasons
                .contains(&DenyReason::InvalidId("branch", evil.into())),
            "expected InvalidId for active_lease.branch_id, got {:?}",
            d.reasons
        );

        // 8. Signed override NEVER bypasses invalid workspace.id
        let mut ovr_ws_spec = base_spec();
        ovr_ws_spec.workspace.id = evil.into();
        ovr_ws_spec.workspace.egress = EgressClass::Unrestricted;
        ovr_ws_spec.override_grant = Some(signed_override(
            spec_hash(&ovr_ws_spec),
            EgressClass::Unrestricted,
            ovr_ws_spec.now_epoch_s + 300,
            "override must not bypass invalid id",
            "human",
            &TRUSTED_SK,
        ));
        let d = admit_workspace_with_keys(&ovr_ws_spec, &trusted);
        assert!(!d.admitted);
        assert!(
            d.reasons
                .contains(&DenyReason::InvalidId("actor", evil.into())),
            "expected InvalidId even with valid override, got {:?}",
            d.reasons
        );
    }

    #[test]
    fn workspace_untrusted_reflects_propagated_taint() {
        let mut spec = base_spec();
        spec.volumes.push(VolumeSpec {
            id: "dirty-ro".into(),
            mode: VolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Untrusted,
        });
        spec.workspace.integrity = Integrity::Trusted;
        spec.workspace.secrets = vec![];
        spec.workspace.mounts = vec![
            MountSpec {
                volume_id: "dirty-ro".into(),
                intent: MountIntent::Ro,
                branch_id: None,
            },
            MountSpec {
                volume_id: "repo".into(),
                intent: MountIntent::BranchCommit,
                branch_id: Some("b-prop".into()),
            },
        ];
        let d = admit_workspace(&spec);
        assert!(d.admitted, "unexpected denial: {:?}", d.reasons);
        assert!(
            d.workspace_untrusted,
            "reading an Untrusted RO volume must propagate workspace_untrusted=true"
        );

        // Clean trusted workspace reading only Trusted volume stays untainted.
        spec.workspace.mounts.remove(0);
        let clean = admit_workspace(&spec);
        assert!(clean.admitted);
        assert!(!clean.workspace_untrusted);

        // Unrestricted egress taints workspace even when declared Trusted.
        spec.volumes[1].sensitivity = Sensitivity::Public;
        spec.workspace.egress = EgressClass::Unrestricted;
        let egress_taint = admit_workspace(&spec);
        assert!(egress_taint.admitted);
        assert!(egress_taint.workspace_untrusted);
    }

    #[test]
    fn session_grant_enforces_scope_expiry_worker_offline_and_never_unrestricted() {
        let mut spec = base_spec();
        spec.workspace.integrity = Integrity::Untrusted;
        spec.workspace.secrets = vec![];
        spec.workspace.egress = EgressClass::Restricted {
            policy_id: "llm-api".into(),
        };
        spec.volumes.push(VolumeSpec {
            id: "other".into(),
            mode: VolumeMode::Branchable,
            sensitivity: Sensitivity::Sensitive,
            integrity: Integrity::Trusted,
        });
        spec.secrets = vec![SecretSpec {
            id: "api-key".into(),
        }];

        // Valid planner session grant authorizes restricted policy on attached volumes without global opt-in.
        let valid_sg = SessionGrant {
            session_id: "sess-1".into(),
            allowed_egress_policy: Some("llm-api".into()),
            attached_volumes: vec!["repo".into(), "pg-data".into()],
            allowed_secrets: vec![],
            is_worker: false,
            expires_at: spec.now_epoch_s + 300,
        };
        spec.session_grant = Some(valid_sg.clone());
        let d = admit_workspace(&spec);
        assert!(
            d.admitted,
            "expected valid session admit, got {:?}",
            d.reasons
        );

        // Never admits Unrestricted egress.
        spec.workspace.egress = EgressClass::Unrestricted;
        let d = admit_workspace(&spec);
        assert!(!d.admitted);
        assert!(
            d.reasons
                .contains(&DenyReason::SessionUnrestrictedEgressForbidden {
                    session_id: "sess-1".into()
                })
        );

        // Mismatched restricted policy rejected.
        spec.workspace.egress = EgressClass::Restricted {
            policy_id: "evil-api".into(),
        };
        let d = admit_workspace(&spec);
        assert!(!d.admitted);
        assert!(d.reasons.iter().any(|r| matches!(
            r,
            DenyReason::SessionEgressPolicyMismatch { policy_id, .. } if policy_id == "evil-api"
        )));

        // Expired session rejected.
        spec.workspace.egress = EgressClass::Restricted {
            policy_id: "llm-api".into(),
        };
        spec.session_grant.as_mut().unwrap().expires_at = spec.now_epoch_s;
        let d = admit_workspace(&spec);
        assert!(!d.admitted);
        assert!(d.reasons.contains(&DenyReason::SessionExpired {
            session_id: "sess-1".into()
        }));

        // Unattached volume rejected.
        spec.session_grant = Some(valid_sg.clone());
        spec.workspace.mounts.push(MountSpec {
            volume_id: "other".into(),
            intent: MountIntent::Ro,
            branch_id: None,
        });
        let d = admit_workspace(&spec);
        assert!(!d.admitted);
        assert!(d.reasons.contains(&DenyReason::SessionVolumeNotAttached {
            session_id: "sess-1".into(),
            volume_id: "other".into()
        }));
        spec.workspace.mounts.pop();

        // Worker box must be strictly offline and zero secrets even if parent session allowed them.
        let mut worker_sg = valid_sg;
        worker_sg.is_worker = true;
        worker_sg.allowed_secrets = vec!["api-key".into()];
        spec.session_grant = Some(worker_sg.clone());
        spec.workspace.secrets = vec!["api-key".into()];
        let d = admit_workspace(&spec);
        assert!(!d.admitted);
        assert!(
            d.reasons
                .contains(&DenyReason::SessionWorkerEgressForbidden {
                    session_id: "sess-1".into()
                })
        );
        assert!(d.reasons.contains(&DenyReason::SessionSecretNotAllowed {
            session_id: "sess-1".into(),
            secret_id: "api-key".into()
        }));

        // Offline worker with zero secrets passes cleanly.
        spec.workspace.egress = EgressClass::None;
        spec.workspace.secrets.clear();
        let d = admit_workspace(&spec);
        assert!(
            d.admitted,
            "expected offline worker admit, got {:?}",
            d.reasons
        );

        // HostPolicy JSON serialization never contains `session_grant`.
        let hp_json = serde_json::to_string(&crate::HostPolicy::default()).unwrap();
        assert!(!hp_json.contains("session_grant"));
    }
}
