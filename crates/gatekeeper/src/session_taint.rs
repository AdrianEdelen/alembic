//! Pure planner session bidirectional taint tracking and `StartAgentSession` anti-exfiltration
//! checks, mirrored 1-to-1 in `proofs/Gatekeeper.lean`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::model::EgressClass;

/// Security label summary of a single volume evaluated for planner/agent isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeTaintInfo {
    pub id: String,
    pub sensitive: bool,
    pub untrusted: bool,
}

/// Monotone in-memory taint state accumulated by a single planner session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannerTaintState {
    pub read_sensitive: bool,
    pub read_untrusted: bool,
    #[serde(default)]
    pub sensitive_volumes_read: BTreeSet<String>,
}

/// Check whether a planner session may read `vol` without creating a cross-domain bridge.
pub fn check_planner_volume_read(
    state: &PlannerTaintState,
    vol: &VolumeTaintInfo,
) -> Result<(), String> {
    if state.sensitive_volumes_read.contains(&vol.id) {
        return Ok(());
    }
    if state.read_sensitive && vol.untrusted {
        return Err(format!(
            "planner session tainted by sensitive read cannot read untrusted volume '{}'",
            vol.id
        ));
    }
    if state.read_untrusted && vol.sensitive {
        return Err(format!(
            "planner session tainted by untrusted input cannot read sensitive volume '{}'",
            vol.id
        ));
    }
    Ok(())
}

/// Check whether a planner session may launch or dry-run a workspace with `egress` reading
/// `read_vols` (all volumes mounted with a reading intent).
pub fn check_planner_workspace_taint(
    state: &PlannerTaintState,
    egress: &EgressClass,
    read_vols: &[VolumeTaintInfo],
    is_dry_run_check: bool,
) -> Result<(), String> {
    if *egress != EgressClass::None && state.read_sensitive {
        return Err(
            "planner session tainted by prior sensitive read cannot request non-none egress".into(),
        );
    }
    let mut sens_vols: Vec<&str> = Vec::new();
    let mut untr_vols: Vec<&str> = Vec::new();
    for vol in read_vols {
        check_planner_volume_read(state, vol)?;
        if vol.sensitive {
            sens_vols.push(&vol.id);
        }
        if vol.untrusted {
            untr_vols.push(&vol.id);
        }
    }
    if !is_dry_run_check {
        let mixed_distinct_vols = sens_vols
            .iter()
            .any(|sv| untr_vols.iter().any(|uv| uv != sv));
        let sens_with_egress = *egress != EgressClass::None && !sens_vols.is_empty();
        if mixed_distinct_vols || sens_with_egress {
            return Err(
                "planner request cannot combine distinct Sensitive and Untrusted reads (or Sensitive with egress) in one call"
                    .into(),
            );
        }
    }
    Ok(())
}

/// Record newly read sensitive volumes and/or untrusted input monotonically into `state`.
pub fn record_planner_taint_state(
    state: &mut PlannerTaintState,
    sensitive_vols: &[String],
    untrusted: bool,
) {
    if !sensitive_vols.is_empty() {
        state.read_sensitive = true;
        for v in sensitive_vols {
            state.sensitive_volumes_read.insert(v.clone());
        }
    }
    if untrusted {
        state.read_untrusted = true;
    }
}

/// Check anti-exfiltration invariants before starting a Planner Box (`StartAgentSession`).
pub fn check_agent_session_start(
    egress: &EgressClass,
    attached_vols: &[VolumeTaintInfo],
) -> Result<(), String> {
    if *egress == EgressClass::Unrestricted {
        return Err("unrestricted egress is forbidden for Planner Box sessions".into());
    }
    if *egress != EgressClass::None {
        let mut any_sens = false;
        let mut any_untr = false;
        for vol in attached_vols {
            if vol.sensitive && vol.untrusted {
                return Err(format!(
                    "online Planner Box cannot attach Sensitive+Untrusted volume '{}'",
                    vol.id
                ));
            }
            any_sens |= vol.sensitive;
            any_untr |= vol.untrusted;
        }
        if any_sens && any_untr {
            return Err(
                "online Planner Box cannot combine Sensitive and Untrusted volumes".into(),
            );
        }
    }
    Ok(())
}
