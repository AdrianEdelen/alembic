/-
  PROVISIONAL Stage 0 "hello proof" smoke test (pending ADR-0002 & ADR-0003 sign-off).

  Proves a minimal Layer 1 Anti-Exfiltration invariant (functional-os-model.md §4 #2):
  no ephemeral workspace is admitted if it simultaneously holds untrusted input,
  sensitive data/secrets, and unrestricted external egress without an explicit human override.
-/

namespace PureOS.GatekeeperSmoke

inductive EgressClass where
  | none
  | restricted
  | unrestricted
  deriving DecidableEq, Repr

structure WorkspaceSpec where
  untrustedInput : Bool
  hasSensitiveData : Bool
  egress : EgressClass
  humanOverride : Bool
  deriving DecidableEq, Repr

/-- Layer 1 policy check: reject the untrusted + sensitive + unrestricted-egress triad
    unless an explicit human override is present. -/
def admitWorkspace (ws : WorkspaceSpec) : Bool :=
  !(ws.untrustedInput && ws.hasSensitiveData && (ws.egress == .unrestricted) && !ws.humanOverride)

/-- Soundness: every admitted workspace satisfies the anti-exfiltration invariant. -/
theorem admit_forbids_exfiltration (ws : WorkspaceSpec) :
    admitWorkspace ws = true →
      ¬ (ws.untrustedInput = true ∧
         ws.hasSensitiveData = true ∧
         ws.egress = .unrestricted ∧
         ws.humanOverride = false) := by
  cases ws with
  | mk u s e o =>
    cases u <;> cases s <;> cases e <;> cases o <;> decide

/-- Completeness (anti-vacuity): safe or explicitly overridden workspaces are admitted. -/
theorem admit_allows_compliant (ws : WorkspaceSpec) :
    ¬ (ws.untrustedInput = true ∧
       ws.hasSensitiveData = true ∧
       ws.egress = .unrestricted ∧
       ws.humanOverride = false) →
      admitWorkspace ws = true := by
  cases ws with
  | mk u s e o =>
    cases u <;> cases s <;> cases e <;> cases o <;> decide

/-- Concrete witness: untrusted + sensitive + unrestricted without override is rejected. -/
example :
    admitWorkspace
      { untrustedInput := true
        hasSensitiveData := true
        egress := .unrestricted
        humanOverride := false } = false := rfl

/-- Concrete witness: restricting egress allows admission without override. -/
example :
    admitWorkspace
      { untrustedInput := true
        hasSensitiveData := true
        egress := .restricted
        humanOverride := false } = true := rfl

/-- Concrete witness: explicit human override allows admission. -/
example :
    admitWorkspace
      { untrustedInput := true
        hasSensitiveData := true
        egress := .unrestricted
        humanOverride := true } = true := rfl

end PureOS.GatekeeperSmoke
