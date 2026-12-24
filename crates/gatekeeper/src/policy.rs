use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::model::{
    ActiveLease, EgressClass, Integrity, LeaseKind, MountIntent, MountSpec, OverrideGrant,
    Sensitivity, SystemSpec, VolumeMode, VolumeSpec, spec_hash,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    DuplicateActorId(String),
    EmptyId(&'static str),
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
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateActorId(id) => write!(f, "duplicate actor id '{id}'"),
            Self::EmptyId(kind) => write!(f, "empty {kind} id"),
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
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionDecision {
    pub admitted: bool,
    pub reasons: Vec<DenyReason>,
    pub spec_hash: String,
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
) -> bool {
    let Some(g) = grant else {
        return false;
    };
    g.spec_hash == expected_hash
        && now_epoch_s < g.expires_at
        && !g.reason.is_empty()
        && !g.principal.is_empty()
        && &g.target_egress == required_egress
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
        } else if !actor_ids.insert(a.id) {
            reasons.push(DenyReason::DuplicateActorId(a.id.to_owned()));
        }
    }

    let mut volumes = HashMap::new();
    for v in &spec.volumes {
        if v.id.is_empty() {
            reasons.push(DenyReason::EmptyId("volume"));
        } else if volumes.insert(v.id.as_str(), v).is_some() {
            reasons.push(DenyReason::DuplicateVolumeId(v.id.clone()));
        }
    }

    let mut secrets = HashSet::new();
    for s in &spec.secrets {
        if s.id.is_empty() {
            reasons.push(DenyReason::EmptyId("secret"));
        } else if !secrets.insert(s.id.as_str()) {
            reasons.push(DenyReason::DuplicateSecretId(s.id.clone()));
        }
    }

    for a in actors {
        for m in a.mounts {
            if !volumes.contains_key(m.volume_id.as_str()) {
                reasons.push(DenyReason::UnknownVolume(m.volume_id.clone()));
            }
        }
        for s in a.secrets {
            if !secrets.contains(s.as_str()) {
                reasons.push(DenyReason::UnknownSecret(s.clone()));
            }
        }
    }

    for lease in &spec.active_leases {
        if !volumes.contains_key(lease.volume_id.as_str()) {
            reasons.push(DenyReason::UnknownVolume(lease.volume_id.clone()));
        }
    }

    for pipe in &spec.pipes {
        if !actor_ids.contains(pipe.from.as_str()) {
            reasons.push(DenyReason::UnknownPipeActor(pipe.from.clone()));
        }
        if !actor_ids.contains(pipe.to.as_str()) {
            reasons.push(DenyReason::UnknownPipeActor(pipe.to.clone()));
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

    // Permanent services cannot mount branchable volumes writable.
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
        }
    }

    // Proposed workspace mounts: mode checks + lease conflicts.
    for m in &spec.workspace.mounts {
        if let Some(vol) = volumes.get(m.volume_id.as_str()) {
            check_mount_mode(m, vol, reasons);
        }
        check_mount_against_leases(m, &spec.active_leases, reasons);
    }

    // Duplicate writable mounts within workspace.
    let mounts = &spec.workspace.mounts;
    for i in 0..mounts.len() {
        for j in (i + 1)..mounts.len() {
            if writable_mounts_conflict(&mounts[i], &mounts[j]) {
                reasons.push(DenyReason::DuplicateWritableMount {
                    volume_id: mounts[i].volume_id.clone(),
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
    reasons: &mut Vec<DenyReason>,
) {
    for lease in leases {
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

fn check_anti_exfiltration(
    spec: &SystemSpec,
    actors: &[ActorView<'_>],
    computed_hash: &str,
    reasons: &mut Vec<DenyReason>,
) {
    let mut act_labels: HashMap<&str, TaintLabel> = HashMap::new();
    for a in actors {
        act_labels.insert(
            a.id,
            TaintLabel {
                untrusted: a.integrity == Integrity::Untrusted || a.has_ingress,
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

        // Permanent leases represent live bidirectional RW access by the holding service.
        for lease in &spec.active_leases {
            if lease.kind != LeaseKind::Permanent {
                continue;
            }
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
                );
                if !opted_in && !overridden {
                    reasons.push(DenyReason::ExfiltrationRestrictedEgressNotOptedIn {
                        actor_id: a.id.to_owned(),
                        policy_id: policy_id.clone(),
                    });
                }
            }
        }
    }
}

/// Pure, zero-I/O Gatekeeper admission decision core.
pub fn admit_workspace(spec: &SystemSpec) -> AdmissionDecision {
    let computed_hash = spec_hash(spec);
    let actors = collect_actors(spec);
    let mut reasons = Vec::new();

    let (volumes, _actor_ids) = check_well_formed(spec, &actors, &mut reasons);
    check_exclusivity(spec, &volumes, &mut reasons);
    check_anti_exfiltration(spec, &actors, &computed_hash, &mut reasons);

    AdmissionDecision {
        admitted: reasons.is_empty(),
        reasons,
        spec_hash: computed_hash,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PipeSpec, SecretSpec, ServiceSpec, WorkspaceReq, canonical_json};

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
        spec.override_grant = Some(OverrideGrant {
            spec_hash: h,
            target_egress: EgressClass::Unrestricted,
            expires_at: spec.now_epoch_s, // boundary: expired at expires_at
            reason: "emergency debug".into(),
            principal: "human".into(),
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
        spec.override_grant = Some(OverrideGrant {
            spec_hash: h,
            target_egress: EgressClass::Unrestricted,
            expires_at: spec.now_epoch_s + 300,
            reason: "override egress only".into(),
            principal: "human".into(),
        });
        let decision = admit_workspace(&spec);
        assert!(!decision.admitted);
        assert!(
            decision
                .reasons
                .iter()
                .any(|r| matches!(r, DenyReason::ExclusiveLeaseConflict { .. }))
        );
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
}
