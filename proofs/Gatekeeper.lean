/-
  Alembic Layer 1 Gatekeeper — Formal Policy Model & Soundness Proofs.

  Mirrors `crates/gatekeeper/` 1-to-1 with zero external dependencies (`Init` only).
  Checked offline with `lean -DwarningAsError=true` (zero `sorry`).
-/

import Ids

open Alembic.Ids

namespace Alembic.Gatekeeper

inductive VolumeMode where
  | exclusive
  | branchable
  deriving DecidableEq, Repr

inductive MountIntent where
  | ro
  | forkDiscard
  | output
  | branchCommit
  | exclusiveMaintenance
  deriving DecidableEq, Repr

def MountIntent.isWritable : MountIntent → Bool
  | .ro => false
  | _ => true

def MountIntent.readsVolume : MountIntent → Bool
  | .output => false
  | _ => true

def MountIntent.writesPersistentVolume : MountIntent → Bool
  | .output | .branchCommit | .exclusiveMaintenance => true
  | .ro | .forkDiscard => false

inductive Sensitivity where
  | pub
  | sensitive
  deriving DecidableEq, Repr

inductive Integrity where
  | trusted
  | untrusted
  deriving DecidableEq, Repr

inductive EgressClass where
  | none
  | restricted (policyId : String)
  | unrestricted
  deriving DecidableEq, Repr

structure VolumeSpec where
  id : String
  mode : VolumeMode := .exclusive
  sensitivity : Sensitivity := .sensitive
  integrity : Integrity := .trusted
  deriving DecidableEq, Repr

structure SecretSpec where
  id : String
  deriving DecidableEq, Repr

structure MountSpec where
  volumeId : String
  intent : MountIntent
  branchId : Option String := none
  deriving DecidableEq, Repr

structure PipeSpec where
  fromActor : String
  toActor : String
  deriving DecidableEq, Repr

structure ServiceSpec where
  id : String
  integrity : Integrity := .trusted
  hasIngress : Bool := false
  egress : EgressClass := .none
  mounts : List MountSpec := []
  secrets : List String := []
  deriving DecidableEq, Repr

inductive LeaseKind where
  | permanent
  | maint
  | branch
  deriving DecidableEq, Repr

structure ActiveLease where
  volumeId : String
  holder : String
  kind : LeaseKind
  branchId : Option String := none
  deriving DecidableEq, Repr

structure OverrideGrant where
  specHash : String
  targetEgress : EgressClass
  expiresAt : Nat
  reason : String
  principal : String
  signerPubkeyHex : String := ""
  signatureHex : String := ""
  deriving DecidableEq, Repr

structure WorkspaceReq where
  id : String
  integrity : Integrity := .trusted
  egress : EgressClass := .none
  mounts : List MountSpec := []
  secrets : List String := []
  deriving DecidableEq, Repr

/-- Ephemeral in-memory session capability grant (never persisted to `HostPolicy` / `state.json`). -/
structure SessionGrant where
  sessionId : String
  allowedEgressPolicy : Option String := none
  attachedVolumes : List String := []
  allowedSecrets : List String := []
  isWorker : Bool := false
  expiresAt : Nat
  deriving DecidableEq, Repr

structure SystemSpec where
  volumes : List VolumeSpec := []
  secrets : List SecretSpec := []
  services : List ServiceSpec := []
  pipes : List PipeSpec := []
  activeLeases : List ActiveLease := []
  allowedRestrictedTaintedPolicies : List String := []
  workspace : WorkspaceReq
  nowEpochS : Nat := 0
  overrideGrant : Option OverrideGrant := none
  sessionGrant : Option SessionGrant := none
  deriving DecidableEq, Repr

structure Actor where
  id : String
  integrity : Integrity
  hasIngress : Bool
  egress : EgressClass
  mounts : List MountSpec
  secrets : List String
  deriving DecidableEq, Repr

def allActors (spec : SystemSpec) : List Actor :=
  { id := spec.workspace.id
    integrity := spec.workspace.integrity
    hasIngress := false
    egress := spec.workspace.egress
    mounts := spec.workspace.mounts
    secrets := spec.workspace.secrets } ::
  spec.services.map (fun s =>
    { id := s.id
      integrity := s.integrity
      hasIngress := s.hasIngress
      egress := s.egress
      mounts := s.mounts
      secrets := s.secrets })

def findVolume (spec : SystemSpec) (vid : String) : Option VolumeSpec :=
  spec.volumes.find? (fun v => v.id == vid)

def optIdValid : Option String → Bool
  | none => true
  | some s => isValidId s

def egressIdsValid : EgressClass → Bool
  | .none => true
  | .unrestricted => true
  | .restricted pid => isValidId pid

def mountIdsValid (m : MountSpec) : Bool :=
  isValidId m.volumeId && optIdValid m.branchId

def actorIdsValid (a : Actor) : Bool :=
  isValidId a.id &&
  egressIdsValid a.egress &&
  a.mounts.all mountIdsValid &&
  a.secrets.all isValidId

def checkIdsValid (spec : SystemSpec) : Bool :=
  (allActors spec).all actorIdsValid &&
  spec.volumes.all (fun v => isValidId v.id) &&
  spec.secrets.all (fun s => isValidId s.id) &&
  spec.pipes.all (fun p => isValidId p.fromActor && isValidId p.toActor) &&
  spec.activeLeases.all (fun l =>
    isValidId l.volumeId && isValidId l.holder && optIdValid l.branchId) &&
  spec.allowedRestrictedTaintedPolicies.all isValidId &&
  (match spec.overrideGrant with
   | none => true
   | some g => egressIdsValid g.targetEgress) &&
  (match spec.sessionGrant with
   | none => true
   | some sg =>
     isValidId sg.sessionId &&
     optIdValid sg.allowedEgressPolicy &&
     sg.attachedVolumes.all isValidId &&
     sg.allowedSecrets.all isValidId)

def allValidAndUnique : List String → Bool
  | [] => true
  | x :: xs => isValidId x && !xs.contains x && allValidAndUnique xs

def checkWellFormed (spec : SystemSpec) : Bool :=
  let actors := allActors spec
  let actorIds := actors.map (·.id)
  let volIds := spec.volumes.map (·.id)
  let secIds := spec.secrets.map (·.id)
  allValidAndUnique actorIds &&
  allValidAndUnique volIds &&
  allValidAndUnique secIds &&
  actors.all (fun a =>
    a.mounts.all (fun m => volIds.contains m.volumeId) &&
    a.secrets.all (fun s => secIds.contains s)) &&
  spec.activeLeases.all (fun l => volIds.contains l.volumeId) &&
  spec.pipes.all (fun p => actorIds.contains p.fromActor && actorIds.contains p.toActor)

-- State Exclusivity checks

def mountMatchesMode (m : MountSpec) (v : VolumeSpec) : Bool :=
  match m.intent, v.mode with
  | .branchCommit, .exclusive => false
  | .exclusiveMaintenance, .branchable => false
  | _, _ => true

def mountNoLeaseConflict (m : MountSpec) (l : ActiveLease) : Bool :=
  if l.volumeId != m.volumeId then
    true
  else
    match m.intent with
    | .exclusiveMaintenance | .output => false
    | .branchCommit =>
      !(l.kind == .permanent || l.kind == .maint ||
        (l.kind == .branch && l.branchId == m.branchId))
    | .ro | .forkDiscard => true

def serviceMountNoLeaseConflict (svcId : String) (m : MountSpec) (l : ActiveLease) : Bool :=
  if l.kind == .permanent && l.holder == svcId then
    true
  else
    mountNoLeaseConflict m l

def writableMountsConflict (a b : MountSpec) : Bool :=
  a.intent.isWritable && b.intent.isWritable && a.volumeId == b.volumeId &&
  (a.intent == .exclusiveMaintenance || a.intent == .output ||
   b.intent == .exclusiveMaintenance || b.intent == .output ||
   a.branchId == b.branchId)

def noDuplicateWritableMounts : List MountSpec → Bool
  | [] => true
  | m :: ms => ms.all (fun m' => !writableMountsConflict m m') && noDuplicateWritableMounts ms

def allActorMounts (spec : SystemSpec) : List MountSpec :=
  (allActors spec).flatMap (·.mounts)

def checkExclusivity (spec : SystemSpec) : Bool :=
  let leasesOk := spec.activeLeases.all (fun l =>
    match findVolume spec l.volumeId with
    | some v => !(v.mode == .branchable && (l.kind == .permanent || l.kind == .maint))
    | none => false)
  let servicesOk := spec.services.all (fun svc =>
    svc.mounts.all (fun m =>
      (match findVolume spec m.volumeId with
       | some v => mountMatchesMode m v && !(m.intent.isWritable && v.mode == .branchable)
       | none => false) &&
      spec.activeLeases.all (fun l => serviceMountNoLeaseConflict svc.id m l)))
  let wsMountsOk := spec.workspace.mounts.all (fun m =>
    (match findVolume spec m.volumeId with
     | some v => mountMatchesMode m v
     | none => false) &&
    spec.activeLeases.all (fun l => mountNoLeaseConflict m l))
  leasesOk && servicesOk && wsMountsOk && noDuplicateWritableMounts (allActorMounts spec)

-- Transitive Taint Closure & Anti-Exfiltration

structure TaintLabel where
  untrusted : Bool := false
  sensitive : Bool := false
  reachable : Bool := false
  deriving DecidableEq, Repr

def TaintLabel.merge (a b : TaintLabel) : TaintLabel :=
  { untrusted := a.untrusted || b.untrusted
    sensitive := a.sensitive || b.sensitive
    reachable := a.reachable || b.reachable }

structure TaintState where
  actors : List (String × TaintLabel)
  vols : List (String × TaintLabel)
  deriving DecidableEq, Repr

def lookupLabel (entries : List (String × TaintLabel)) (id : String) : TaintLabel :=
  match entries.find? (fun p => p.1 == id) with
  | some (_, lbl) => lbl
  | none => {}

def stepActorLabel (spec : SystemSpec) (st : TaintState) (a : Actor) (cur : TaintLabel) : TaintLabel :=
  let fromMounts := a.mounts.foldl (fun acc m =>
    if m.intent.readsVolume then acc.merge (lookupLabel st.vols m.volumeId) else acc) cur
  let fromLeases := spec.activeLeases.foldl (fun acc l =>
    if l.holder == a.id then
      acc.merge (lookupLabel st.vols l.volumeId)
    else acc) fromMounts
  spec.pipes.foldl (fun acc p =>
    let acc1 := if p.fromActor == a.id then acc.merge (lookupLabel st.actors p.toActor) else acc
    if p.toActor == a.id then acc1.merge (lookupLabel st.actors p.fromActor) else acc1) fromLeases

def stepVolLabel (spec : SystemSpec) (st : TaintState) (vid : String) (cur : TaintLabel) : TaintLabel :=
  let fromActors := (allActors spec).foldl (fun acc a =>
    a.mounts.foldl (fun acc2 m =>
      if m.volumeId == vid && m.intent.writesPersistentVolume then
        acc2.merge (lookupLabel st.actors a.id)
      else acc2) acc) cur
  spec.activeLeases.foldl (fun acc l =>
    if l.volumeId == vid then
      acc.merge (lookupLabel st.actors l.holder)
    else acc) fromActors

def stepClosure (spec : SystemSpec) (st : TaintState) : TaintState :=
  let actors := allActors spec
  let nextActors := st.actors.map (fun (aid, cur) =>
    match actors.find? (fun a => a.id == aid) with
    | some a => (aid, stepActorLabel spec st a cur)
    | none => (aid, cur))
  let nextVols := st.vols.map (fun (vid, cur) =>
    (vid, stepVolLabel spec st vid cur))
  { actors := nextActors, vols := nextVols }

def iterateClosure (spec : SystemSpec) : Nat → TaintState → TaintState
  | 0, st => st
  | n + 1, st => iterateClosure spec n (stepClosure spec st)

def runClosure (spec : SystemSpec) : TaintState :=
  let actors := allActors spec
  let init : TaintState :=
    { actors := actors.map (fun a =>
        (a.id, { untrusted := a.integrity == .untrusted || a.hasIngress || a.egress == .unrestricted
                 sensitive := !a.secrets.isEmpty
                 reachable := a.id == spec.workspace.id }))
      vols := spec.volumes.map (fun v =>
        (v.id, { untrusted := v.integrity == .untrusted
                 sensitive := v.sensitivity == .sensitive
                 reachable := false })) }
  iterateClosure spec (actors.length + spec.volumes.length) init

def hasValidOverride
    (grant : Option OverrideGrant)
    (expectedHash : String)
    (nowEpochS : Nat)
    (requiredEgress : EgressClass)
    (overrideSigValid : Bool := false) : Bool :=
  match grant with
  | none => false
  | some g =>
    overrideSigValid &&
    g.specHash == expectedHash &&
    decide (nowEpochS < g.expiresAt) &&
    !g.reason.isEmpty &&
    !g.principal.isEmpty &&
    g.targetEgress == requiredEgress

def checkSessionGrant (spec : SystemSpec) : Bool :=
  match spec.sessionGrant with
  | none => true
  | some sg =>
    let unexpired := decide (spec.nowEpochS < sg.expiresAt)
    let volsOk := spec.workspace.mounts.all (fun m => sg.attachedVolumes.contains m.volumeId)
    let secretsOk := spec.workspace.secrets.all (fun s => !sg.isWorker && sg.allowedSecrets.contains s)
    let egressOk :=
      match spec.workspace.egress with
      | .none => true
      | .unrestricted => false
      | .restricted pid => !sg.isWorker && sg.allowedEgressPolicy == some pid
    unexpired && volsOk && secretsOk && egressOk

def actorAntiExfilOk
    (spec : SystemSpec)
    (computedHash : String)
    (st : TaintState)
    (a : Actor)
    (overrideSigValid : Bool := false) : Bool :=
  let lbl := lookupLabel st.actors a.id
  if !(lbl.reachable && lbl.untrusted && lbl.sensitive) then
    true
  else
    let ingressOk :=
      !a.hasIngress ||
        hasValidOverride spec.overrideGrant computedHash spec.nowEpochS .unrestricted overrideSigValid
    let egressOk :=
      match a.egress with
      | .none => true
      | .unrestricted =>
        hasValidOverride spec.overrideGrant computedHash spec.nowEpochS .unrestricted overrideSigValid
      | .restricted pid =>
        spec.allowedRestrictedTaintedPolicies.contains pid ||
        hasValidOverride spec.overrideGrant computedHash spec.nowEpochS (.restricted pid) overrideSigValid
    ingressOk && egressOk

def checkAntiExfiltration
    (spec : SystemSpec)
    (computedHash : String)
    (overrideSigValid : Bool := false) : Bool :=
  let st := runClosure spec
  (allActors spec).all (fun a => actorAntiExfilOk spec computedHash st a overrideSigValid)

def admitWorkspace
    (spec : SystemSpec)
    (computedHash : String)
    (overrideSigValid : Bool := false) : Bool :=
  checkIdsValid spec &&
  checkWellFormed spec &&
  checkExclusivity spec &&
  checkSessionGrant spec &&
  checkAntiExfiltration spec computedHash overrideSigValid

-- Helper lemmas for clean proofs

/-- Looking up a volume by its ID in a list with unique IDs returns that exact volume. -/
private theorem findVolume_unique_match
    (vols : List VolumeSpec) (v : VolumeSpec)
    (hUniq : allValidAndUnique (vols.map (·.id)) = true)
    (hMem : v ∈ vols) :
    vols.find? (fun x => x.id == v.id) = some v := by
  induction vols with
  | nil => cases hMem
  | cons hd tl ih =>
    simp only [List.map_cons, allValidAndUnique, Bool.and_eq_true, Bool.not_eq_true'] at hUniq
    obtain ⟨⟨_, hNotIn⟩, hTlUniq⟩ := hUniq
    simp only [List.mem_cons] at hMem
    rcases hMem with rfl | hInTl
    · simp [List.find?]
    · have hNe : (hd.id == v.id) = false := by
        cases hEq : (hd.id == v.id)
        · rfl
        · exfalso
          have hEqStr : hd.id = v.id := beq_iff_eq.mp hEq
          have hMemId : v.id ∈ tl.map (·.id) := List.mem_map_of_mem hInTl
          rw [← hEqStr] at hMemId
          have hContains : (tl.map (·.id)).contains hd.id = true := List.elem_eq_true_of_mem hMemId
          rw [hNotIn] at hContains
          cases hContains
      simp [List.find?, hNe, ih hTlUniq hInTl]

-- Universal Kernel-Checked Theorems

/-- Merging two taint labels never drops an already-set untrusted, sensitive, or reachability bit
    (monotone lattice join supporting fixed-point taint closure). -/
theorem taint_merge_monotone (a b : TaintLabel) :
    (a.untrusted = true → (a.merge b).untrusted = true) ∧
    (a.sensitive = true → (a.merge b).sensitive = true) ∧
    (a.reachable = true → (a.merge b).reachable = true) := by
  refine ⟨?_, ?_, ?_⟩ <;> intro h <;> simp [TaintLabel.merge, h]

/-- Fail-closed cryptographic override soundness: without out-of-band host
    signature verification (`overrideSigValid = false`), `hasValidOverride` is always `false`. -/
theorem unsigned_override_never_valid
    (grant : Option OverrideGrant) (expectedHash : String)
    (nowEpochS : Nat) (requiredEgress : EgressClass) :
    hasValidOverride grant expectedHash nowEpochS requiredEgress false = false := by
  cases grant <;> rfl

/-- Anti-exfiltration soundness: whenever the Gatekeeper admits a workspace,
    no actor reachable in the transitive taint closure can be untrusted and sensitive with
    unrestricted egress (or external ingress) unless a valid, host-verified, unexpired override
    matches spec_hash. -/
theorem admit_forbids_exfiltration
    (spec : SystemSpec) (computedHash : String) (overrideSigValid : Bool) (a : Actor)
    (hAdmit : admitWorkspace spec computedHash overrideSigValid = true)
    (hActor : a ∈ allActors spec) :
    let st := runClosure spec
    let lbl := lookupLabel st.actors a.id
    ¬ (lbl.reachable = true ∧
       lbl.untrusted = true ∧
       lbl.sensitive = true ∧
       (a.egress = .unrestricted ∨ a.hasIngress = true) ∧
       hasValidOverride spec.overrideGrant computedHash spec.nowEpochS .unrestricted overrideSigValid = false) := by
  intro st lbl ⟨hReach, hUntr, hSens, hSink, hNoOvr⟩
  simp only [admitWorkspace, Bool.and_eq_true] at hAdmit
  have hAnti := hAdmit.2
  simp only [checkAntiExfiltration, List.all_eq_true] at hAnti
  have hOk := hAnti a hActor
  simp only [actorAntiExfilOk, show runClosure spec = st from rfl,
    show lookupLabel st.actors a.id = lbl from rfl, hReach, hUntr, hSens,
    Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true] at hOk
  rcases hSink with hUnres | hIng
  · rw [hUnres, hNoOvr] at hOk
    exact Bool.false_ne_true hOk.2
  · rw [hIng, hNoOvr] at hOk
    simp at hOk

/-- Conservative restricted egress soundness: whenever the Gatekeeper admits
    a workspace, a reachable untrusted and sensitive actor with restricted(policy_id) egress is
    allowed only if policy_id is explicitly opted into or authorized by a valid, host-verified,
    unexpired human override. -/
theorem admit_forbids_restricted_tainted_without_optin
    (spec : SystemSpec) (computedHash : String) (overrideSigValid : Bool) (a : Actor) (pid : String)
    (hAdmit : admitWorkspace spec computedHash overrideSigValid = true)
    (hActor : a ∈ allActors spec)
    (hEgress : a.egress = .restricted pid) :
    let st := runClosure spec
    let lbl := lookupLabel st.actors a.id
    (lbl.reachable = true ∧ lbl.untrusted = true ∧ lbl.sensitive = true) →
      (pid ∈ spec.allowedRestrictedTaintedPolicies ∨
       hasValidOverride spec.overrideGrant computedHash spec.nowEpochS (.restricted pid) overrideSigValid = true) := by
  intro st lbl ⟨hReach, hUntr, hSens⟩
  simp only [admitWorkspace, Bool.and_eq_true] at hAdmit
  have hAnti := hAdmit.2
  simp only [checkAntiExfiltration, List.all_eq_true] at hAnti
  have hOk := hAnti a hActor
  simp only [actorAntiExfilOk, show runClosure spec = st from rfl,
    show lookupLabel st.actors a.id = lbl from rfl, hReach, hUntr, hSens,
    Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hEgress,
    Bool.and_eq_true, Bool.or_eq_true] at hOk
  rcases hOk.2 with hOptIn | hOvr
  · exact Or.inl (List.mem_of_elem_eq_true hOptIn)
  · exact Or.inr hOvr

/-- State exclusivity soundness: whenever the Gatekeeper admits a workspace,
    every mount obeys its volume mode (no branch_commit on exclusive, no exclusive_maintenance
    on branchable), no exclusive writer collides with an active lease (for workspace or services,
    ignoring only a service's own Permanent lease), no branch_commit collides with a
    permanent/maint/same-branch lease, and no two writable mounts across any actors collide. -/
theorem admit_enforces_exclusivity
    (spec : SystemSpec) (computedHash : String) (overrideSigValid : Bool)
    (hAdmit : admitWorkspace spec computedHash overrideSigValid = true) :
    (∀ m ∈ spec.workspace.mounts, ∀ v ∈ spec.volumes, v.id = m.volumeId →
      (m.intent = .branchCommit → v.mode = .branchable) ∧
      (m.intent = .exclusiveMaintenance → v.mode = .exclusive)) ∧
    (∀ m ∈ spec.workspace.mounts,
      (m.intent = .exclusiveMaintenance ∨ m.intent = .output) →
      ∀ l ∈ spec.activeLeases, l.volumeId = m.volumeId → False) ∧
    (∀ m ∈ spec.workspace.mounts,
      m.intent = .branchCommit →
      ∀ l ∈ spec.activeLeases, l.volumeId = m.volumeId →
        l.kind ≠ .permanent ∧ l.kind ≠ .maint ∧
        (l.kind = .branch → l.branchId ≠ m.branchId)) ∧
    (∀ svc ∈ spec.services, ∀ m ∈ svc.mounts,
      (m.intent = .exclusiveMaintenance ∨ m.intent = .output) →
      ∀ l ∈ spec.activeLeases, l.volumeId = m.volumeId →
        ¬ (l.kind = .permanent ∧ l.holder = svc.id) → False) ∧
    noDuplicateWritableMounts (allActorMounts spec) = true := by
  simp only [admitWorkspace, Bool.and_eq_true] at hAdmit
  obtain ⟨⟨⟨⟨_, hWf⟩, hExcl⟩, _⟩, _⟩ := hAdmit
  simp only [checkWellFormed, Bool.and_eq_true] at hWf
  have hVolUniq : allValidAndUnique (spec.volumes.map (·.id)) = true := hWf.1.1.1.1.2
  simp only [checkExclusivity, Bool.and_eq_true] at hExcl
  obtain ⟨⟨⟨_, hServices⟩, hWsMounts⟩, hNoDup⟩ := hExcl
  simp only [List.all_eq_true] at hWsMounts hServices
  refine ⟨?_, ?_, ?_, ?_, hNoDup⟩
  · intro m hM v hV hVid
    have hMount := hWsMounts m hM
    simp only [Bool.and_eq_true] at hMount
    have hFind : findVolume spec m.volumeId = some v := by
      unfold findVolume
      rw [← hVid]
      exact findVolume_unique_match spec.volumes v hVolUniq hV
    rw [hFind] at hMount
    have hMode := hMount.1
    dsimp only at hMode
    unfold mountMatchesMode at hMode
    constructor
    · intro hBc
      rw [hBc] at hMode
      cases hVm : v.mode <;> simp [hVm] at hMode ⊢
    · intro hEm
      rw [hEm] at hMode
      cases hVm : v.mode <;> simp [hVm] at hMode ⊢
  · intro m hM hInt l hL hLid
    have hMount := hWsMounts m hM
    simp only [Bool.and_eq_true, List.all_eq_true] at hMount
    have hLease := hMount.2 l hL
    simp only [mountNoLeaseConflict, hLid, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at hLease
    rcases hInt with hEm | hOut
    · rw [hEm] at hLease; cases hLease
    · rw [hOut] at hLease; cases hLease
  · intro m hM hBc l hL hLid
    have hMount := hWsMounts m hM
    simp only [Bool.and_eq_true, List.all_eq_true] at hMount
    have hLease := hMount.2 l hL
    simp only [mountNoLeaseConflict, hLid, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
      hBc, Bool.not_eq_true', Bool.or_eq_false_iff, Bool.and_eq_false_iff, beq_eq_false_iff_ne] at hLease
    obtain ⟨⟨hNotPerm, hNotMaint⟩, hBranch⟩ := hLease
    refine ⟨hNotPerm, hNotMaint, ?_⟩
    intro hKind
    rcases hBranch with hNotBr | hNeBr
    · exact absurd hKind hNotBr
    · exact hNeBr
  · intro svc hSvc m hM hInt l hL hLid hNotOwnPerm
    have hMount := hServices svc hSvc m hM
    simp only [Bool.and_eq_true, List.all_eq_true] at hMount
    have hLease := hMount.2 l hL
    unfold serviceMountNoLeaseConflict at hLease
    have hCondFalse : (l.kind == .permanent && l.holder == svc.id) = false := by
      cases hK : (l.kind == .permanent)
      · rfl
      · cases hH : (l.holder == svc.id)
        · rfl
        · exact absurd ⟨beq_iff_eq.mp hK, beq_iff_eq.mp hH⟩ hNotOwnPerm
    simp only [hCondFalse, Bool.false_eq_true, ↓reduceIte,
      mountNoLeaseConflict, hLid, bne_self_eq_false] at hLease
    rcases hInt with hEm | hOut
    · rw [hEm] at hLease; cases hLease
    · rw [hOut] at hLease; cases hLease

/-- Anti-vacuity (completeness): the Gatekeeper does not vacuously reject everything — any
    compliant isolated workspace with egress=none mounting a declared volume read-only is admitted. -/
theorem admit_allows_compliant
    (wsId volId : String)
    (mode : VolumeMode) (sens : Sensitivity) (volInteg wsInteg : Integrity)
    (hWs : isValidId wsId = true)
    (hVol : isValidId volId = true)
    (computedHash : String) :
    admitWorkspace
      { volumes := [{ id := volId, mode := mode, sensitivity := sens, integrity := volInteg }]
        workspace :=
          { id := wsId
            integrity := wsInteg
            egress := .none
            mounts := [{ volumeId := volId, intent := .ro }] } }
      computedHash = true := by
  simp [admitWorkspace, checkIdsValid, checkWellFormed, checkExclusivity, checkSessionGrant,
    checkAntiExfiltration, allActors, allActorMounts, allValidAndUnique, actorIdsValid,
    egressIdsValid, mountIdsValid, optIdValid, findVolume, mountMatchesMode,
    noDuplicateWritableMounts, actorAntiExfilOk, hWs, hVol]

/-- Path-traversal identifiers such as `"../escape"` are kernel-provably rejected by `isValidId`. -/
theorem isValidId_rejects_dotdot_escape : isValidId "../escape" = false := by
  decide

/-- Embedded `".."` traversal sequences are rejected by `isValidId` even with an alphanumeric prefix. -/
theorem isValidId_rejects_embedded_dotdot : isValidId "a..b" = false := by
  decide

/-- Invalid identifier rejection: whenever `spec.workspace.id` fails `isValidId`,
    the Gatekeeper unconditionally denies admission regardless of hash or override signature. -/
theorem admitWorkspace_rejects_invalid_workspace_id
    (spec : SystemSpec) (computedHash : String) (overrideSigValid : Bool)
    (hInvalid : isValidId spec.workspace.id = false) :
    admitWorkspace spec computedHash overrideSigValid = false := by
  simp [admitWorkspace, checkIdsValid, allActors, actorIdsValid, hInvalid]

-- §4 Invariant #1: Pipe Reachability & Secret Non-Interference

/-- Direct undirected pipe adjacency between two actor IDs in `spec.pipes`. -/
def PipeAdj (spec : SystemSpec) (u v : String) : Prop :=
  ∃ p ∈ spec.pipes, (p.fromActor = u ∧ p.toActor = v) ∨ (p.fromActor = v ∧ p.toActor = u)

/-- Explicit undirected path of declared `spec.pipes` connecting actor `u` to actor `v`. -/
inductive PipePath (spec : SystemSpec) : String → String → Prop where
  | refl (u : String) : PipePath spec u u
  | step {u v w : String} : PipeAdj spec u v → PipePath spec v w → PipePath spec u w

/-- Condition stating that no persistent volume writes or active leases bridge reachability
    outside declared `spec.pipes` (read-only and `fork_discard` mounts remain allowed). -/
def NoVolumeReachBridge (spec : SystemSpec) : Prop :=
  (∀ a ∈ allActors spec, ∀ m ∈ a.mounts, m.intent.writesPersistentVolume = false) ∧
  spec.activeLeases = []

/-- Removes `secId` from every actor's `secrets` list while leaving the rest of `spec` intact. -/
def stripSecret (spec : SystemSpec) (secId : String) : SystemSpec :=
  { spec with
    workspace := { spec.workspace with secrets := spec.workspace.secrets.filter (· != secId) }
    services := spec.services.map (fun s => { s with secrets := s.secrets.filter (· != secId) }) }

private def initTaintState (spec : SystemSpec) : TaintState :=
  { actors := (allActors spec).map (fun a =>
      (a.id, { untrusted := a.integrity == .untrusted || a.hasIngress || a.egress == .unrestricted
               sensitive := !a.secrets.isEmpty
               reachable := a.id == spec.workspace.id }))
    vols := spec.volumes.map (fun v =>
      (v.id, { untrusted := v.integrity == .untrusted
               sensitive := v.sensitivity == .sensitive
               reachable := false })) }

private theorem runClosure_eq_iterate (spec : SystemSpec) :
    runClosure spec = iterateClosure spec ((allActors spec).length + spec.volumes.length) (initTaintState spec) :=
  rfl

private theorem pipeAdj_symm {spec : SystemSpec} {u v : String} (h : PipeAdj spec u v) :
    PipeAdj spec v u := by
  rcases h with ⟨p, hp, ⟨h1, h2⟩ | ⟨h1, h2⟩⟩
  · exact ⟨p, hp, Or.inr ⟨h1, h2⟩⟩
  · exact ⟨p, hp, Or.inl ⟨h1, h2⟩⟩

private theorem pipePath_trans {spec : SystemSpec} {u v w : String}
    (h1 : PipePath spec u v) (h2 : PipePath spec v w) : PipePath spec u w := by
  induction h1 with
  | refl => exact h2
  | step hadj _ ih => exact PipePath.step hadj (ih h2)

private theorem pipePath_snoc {spec : SystemSpec} {u v w : String}
    (h1 : PipePath spec u v) (h2 : PipeAdj spec v w) : PipePath spec u w :=
  pipePath_trans h1 (PipePath.step h2 (PipePath.refl w))

private theorem pipePath_symm {spec : SystemSpec} {u v : String} (h : PipePath spec u v) :
    PipePath spec v u := by
  induction h with
  | refl => exact PipePath.refl _
  | step hadj _ ih => exact pipePath_snoc ih (pipeAdj_symm hadj)

private theorem findActor_unique_match
    (actors : List Actor) (a : Actor)
    (hUniq : allValidAndUnique (actors.map (·.id)) = true)
    (hMem : a ∈ actors) :
    actors.find? (fun x => x.id == a.id) = some a := by
  induction actors with
  | nil => cases hMem
  | cons hd tl ih =>
    simp only [List.map_cons, allValidAndUnique, Bool.and_eq_true, Bool.not_eq_true'] at hUniq
    obtain ⟨⟨_, hNotIn⟩, hTlUniq⟩ := hUniq
    simp only [List.mem_cons] at hMem
    rcases hMem with rfl | hInTl
    · simp [List.find?]
    · have hNe : (hd.id == a.id) = false := by
        cases hEq : (hd.id == a.id)
        · rfl
        · exfalso
          have hEqStr : hd.id = a.id := beq_iff_eq.mp hEq
          have hMemId : a.id ∈ tl.map (·.id) := List.mem_map_of_mem hInTl
          rw [← hEqStr] at hMemId
          have hContains : (tl.map (·.id)).contains hd.id = true := List.elem_eq_true_of_mem hMemId
          rw [hNotIn] at hContains
          cases hContains
      simp [List.find?, hNe, ih hTlUniq hInTl]

private theorem lookupLabel_map_fst
    {α : Type} (xs : List α) (key : α → String) (val : α → TaintLabel)
    (hUniq : allValidAndUnique (xs.map key) = true)
    (x : α) (hx : x ∈ xs) :
    lookupLabel (xs.map (fun y => (key y, val y))) (key x) = val x := by
  unfold lookupLabel
  induction xs with
  | nil => cases hx
  | cons hd tl ih =>
    simp only [List.map_cons, allValidAndUnique, Bool.and_eq_true, Bool.not_eq_true'] at hUniq
    obtain ⟨⟨_, hNotIn⟩, hTlUniq⟩ := hUniq
    simp only [List.mem_cons] at hx
    rcases hx with rfl | hxTl
    · simp only [List.map_cons, List.find?, beq_self_eq_true]
    · have hNe : (key hd == key x) = false := by
        cases hEq : (key hd == key x)
        · rfl
        · exfalso
          have hEqStr : key hd = key x := beq_iff_eq.mp hEq
          have hMemId : key x ∈ tl.map key := List.mem_map_of_mem hxTl
          rw [← hEqStr] at hMemId
          have hContains : (tl.map key).contains (key hd) = true := List.elem_eq_true_of_mem hMemId
          rw [hNotIn] at hContains
          cases hContains
      simp only [List.map_cons, List.find?, hNe]
      exact ih hTlUniq hxTl

private theorem lookupLabel_map_entries
    (entries : List (String × TaintLabel)) (f : String × TaintLabel → String × TaintLabel)
    (hKey : ∀ p, (f p).1 = p.1)
    (hUniq : allValidAndUnique (entries.map Prod.fst) = true)
    (id : String) (lbl : TaintLabel) (hMem : (id, lbl) ∈ entries) :
    lookupLabel (entries.map f) id = (f (id, lbl)).2 := by
  unfold lookupLabel
  induction entries with
  | nil => cases hMem
  | cons hd tl ih =>
    simp only [List.map_cons, allValidAndUnique, Bool.and_eq_true, Bool.not_eq_true'] at hUniq
    obtain ⟨⟨_, hNotIn⟩, hTlUniq⟩ := hUniq
    simp only [List.mem_cons] at hMem
    rcases hMem with rfl | hInTl
    · simp only [List.map_cons, List.find?, hKey, beq_self_eq_true]
    · have hNe : (hd.1 == id) = false := by
        cases hEq : (hd.1 == id)
        · rfl
        · exfalso
          have hEqStr : hd.1 = id := beq_iff_eq.mp hEq
          have hMemId : id ∈ tl.map Prod.fst := List.mem_map.mpr ⟨(id, lbl), hInTl, rfl⟩
          rw [← hEqStr] at hMemId
          have hContains : (tl.map Prod.fst).contains hd.1 = true := List.elem_eq_true_of_mem hMemId
          rw [hNotIn] at hContains
          cases hContains
      simp only [List.map_cons, List.find?, hKey, hNe]
      exact ih hTlUniq hInTl

private theorem lookupLabel_mem_entries
    (entries : List (String × TaintLabel)) (id : String)
    (hUniq : allValidAndUnique (entries.map Prod.fst) = true)
    (lbl : TaintLabel) (hMem : (id, lbl) ∈ entries) :
    lookupLabel entries id = lbl := by
  unfold lookupLabel
  induction entries with
  | nil => cases hMem
  | cons hd tl ih =>
    simp only [List.map_cons, allValidAndUnique, Bool.and_eq_true, Bool.not_eq_true'] at hUniq
    obtain ⟨⟨_, hNotIn⟩, hTlUniq⟩ := hUniq
    simp only [List.mem_cons] at hMem
    rcases hMem with rfl | hInTl
    · simp [List.find?]
    · have hNe : (hd.1 == id) = false := by
        cases hEq : (hd.1 == id)
        · rfl
        · exfalso
          have hEqStr : hd.1 = id := beq_iff_eq.mp hEq
          have hMemId : id ∈ tl.map Prod.fst := List.mem_map.mpr ⟨(id, lbl), hInTl, rfl⟩
          rw [← hEqStr] at hMemId
          have hContains : (tl.map Prod.fst).contains hd.1 = true := List.elem_eq_true_of_mem hMemId
          rw [hNotIn] at hContains
          cases hContains
      simp [List.find?, hNe, ih hTlUniq hInTl]

private theorem lookupLabel_eq_some_of_mem_keys
    (entries : List (String × TaintLabel)) (id : String)
    (hKey : id ∈ entries.map Prod.fst) :
    (id, lookupLabel entries id) ∈ entries := by
  unfold lookupLabel
  induction entries with
  | nil => simp at hKey
  | cons hd tl ih =>
    simp only [List.map_cons, List.mem_cons] at hKey
    by_cases hEq : hd.1 = id
    · rcases hd with ⟨k, v⟩
      dsimp only at hEq
      subst hEq
      simp [List.find?]
    · have hBeq : (hd.1 == id) = false := beq_false_of_ne hEq
      simp only [List.find?, hBeq]
      rcases hKey with hHead | hTail
      · exact absurd hHead.symm hEq
      · exact List.mem_cons_of_mem _ (ih hTail)

private theorem iterateClosure_actor_keys (spec : SystemSpec) (n : Nat) (st : TaintState) :
    (iterateClosure spec n st).actors.map Prod.fst = st.actors.map Prod.fst := by
  induction n generalizing st with
  | zero => rfl
  | succ k ih =>
    simp only [iterateClosure]
    rw [ih]
    unfold stepClosure
    dsimp only
    rw [List.map_map]
    apply List.map_congr_left
    intro p _
    dsimp only [Function.comp]
    cases (allActors spec).find? (fun a => a.id == p.1) <;> rfl

private theorem iterateClosure_vol_keys (spec : SystemSpec) (n : Nat) (st : TaintState) :
    (iterateClosure spec n st).vols.map Prod.fst = st.vols.map Prod.fst := by
  induction n generalizing st with
  | zero => rfl
  | succ k ih =>
    simp only [iterateClosure]
    rw [ih]
    unfold stepClosure
    dsimp only
    rw [List.map_map]
    rfl

private theorem foldl_merge_preserves_reach {α : Type} (xs : List α)
    (f : TaintLabel → α → TaintLabel)
    (hMono : ∀ acc x, acc.reachable = true → (f acc x).reachable = true)
    (init : TaintLabel) (hInit : init.reachable = true) :
    (xs.foldl f init).reachable = true := by
  induction xs generalizing init with
  | nil => exact hInit
  | cons hd tl ih =>
    simp only [List.foldl_cons]
    exact ih (f init hd) (hMono init hd hInit)

private theorem stepActorLabel_preserves_reach (spec : SystemSpec) (st : TaintState)
    (a : Actor) (cur : TaintLabel) (hReach : cur.reachable = true) :
    (stepActorLabel spec st a cur).reachable = true := by
  unfold stepActorLabel
  let fromMounts := a.mounts.foldl (fun acc m =>
    if m.intent.readsVolume then acc.merge (lookupLabel st.vols m.volumeId) else acc) cur
  have h1 : fromMounts.reachable = true := by
    apply foldl_merge_preserves_reach _ _ _ cur hReach
    intro acc m hAcc
    split
    · exact (taint_merge_monotone acc _).2.2 hAcc
    · exact hAcc
  let fromLeases := spec.activeLeases.foldl (fun (acc : TaintLabel) (l : ActiveLease) =>
    if l.holder == a.id then
      acc.merge (lookupLabel st.vols l.volumeId)
    else acc) fromMounts
  have h2 : fromLeases.reachable = true := by
    apply foldl_merge_preserves_reach _ _ _ fromMounts h1
    intro acc l hAcc
    split
    · exact (taint_merge_monotone acc _).2.2 hAcc
    · exact hAcc
  apply foldl_merge_preserves_reach _ _ _ fromLeases h2
  intro acc p hAcc
  let acc1 := if p.fromActor == a.id then acc.merge (lookupLabel st.actors p.toActor) else acc
  have hAcc1 : acc1.reachable = true := by
    dsimp only [acc1]
    split
    · exact (taint_merge_monotone acc _).2.2 hAcc
    · exact hAcc
  by_cases ht : p.toActor = a.id
  · simp only [beq_iff_eq.mpr ht, ↓reduceIte]
    exact (taint_merge_monotone acc1 _).2.2 hAcc1
  · simp only [beq_false_of_ne ht, Bool.false_eq_true, ↓reduceIte]
    exact hAcc1

private theorem stepActorLabel_pipe_propagates_reach (spec : SystemSpec) (st : TaintState)
    (a : Actor) (cur : TaintLabel) (neighbor : String)
    (hAdj : PipeAdj spec neighbor a.id)
    (hNeigh : (lookupLabel st.actors neighbor).reachable = true) :
    (stepActorLabel spec st a cur).reachable = true := by
  unfold stepActorLabel
  rcases hAdj with ⟨p0, hp0, hDir⟩
  have hStep : ∀ (ps : List PipeSpec) (acc : TaintLabel), p0 ∈ ps →
      (ps.foldl (fun acc p =>
        let acc1 := if p.fromActor == a.id then acc.merge (lookupLabel st.actors p.toActor) else acc
        if p.toActor == a.id then acc1.merge (lookupLabel st.actors p.fromActor) else acc1) acc).reachable = true := by
    intro ps
    induction ps with
    | nil => intro _ h; cases h
    | cons hd tl ih =>
      intro acc hMem
      simp only [List.foldl_cons]
      simp only [List.mem_cons] at hMem
      rcases hMem with rfl | hInTl
      · have hAfter : (let acc1 := if p0.fromActor == a.id then acc.merge (lookupLabel st.actors p0.toActor) else acc
            if p0.toActor == a.id then acc1.merge (lookupLabel st.actors p0.fromActor) else acc1).reachable = true := by
          rcases hDir with ⟨hFrom, hTo⟩ | ⟨hFrom, hTo⟩
          · simp only [hTo, beq_self_eq_true, ↓reduceIte, hFrom]
            simp [TaintLabel.merge, hNeigh]
          · simp only [hFrom, beq_self_eq_true, ↓reduceIte, hTo]
            by_cases hSelf : neighbor = a.id
            · rw [hSelf] at hNeigh
              simp [hSelf, TaintLabel.merge, hNeigh]
            · simp [hSelf, TaintLabel.merge, hNeigh]
        apply foldl_merge_preserves_reach _ _ _ _ hAfter
        intro a' p' ha'
        have h1 : (if p'.fromActor == a.id then a'.merge (lookupLabel st.actors p'.toActor) else a').reachable = true := by
          split
          · exact (taint_merge_monotone a' _).2.2 ha'
          · exact ha'
        split
        · exact (taint_merge_monotone _ _).2.2 h1
        · exact h1
      · exact ih _ hInTl
  exact hStep spec.pipes _ hp0

private theorem stepClosure_lookup_actor (spec : SystemSpec) (st : TaintState) (a : Actor)
    (hUniq : allValidAndUnique ((allActors spec).map (·.id)) = true)
    (hKeys : st.actors.map Prod.fst = (allActors spec).map (·.id))
    (hActor : a ∈ allActors spec) :
    lookupLabel (stepClosure spec st).actors a.id =
      stepActorLabel spec st a (lookupLabel st.actors a.id) := by
  have hKeysUniq : allValidAndUnique (st.actors.map Prod.fst) = true := hKeys ▸ hUniq
  have hMemKey : a.id ∈ st.actors.map Prod.fst := hKeys ▸ List.mem_map_of_mem hActor
  have hEntry : (a.id, lookupLabel st.actors a.id) ∈ st.actors :=
    lookupLabel_eq_some_of_mem_keys st.actors a.id hMemKey
  unfold stepClosure
  dsimp only
  rw [lookupLabel_map_entries st.actors _ (fun p => by cases (allActors spec).find? (fun a => a.id == p.1) <;> rfl)
    hKeysUniq a.id (lookupLabel st.actors a.id) hEntry]
  dsimp only
  rw [findActor_unique_match (allActors spec) a hUniq hActor]

private theorem iterateClosure_preserves_reach (spec : SystemSpec) (n : Nat) (st : TaintState) (a : Actor)
    (hUniq : allValidAndUnique ((allActors spec).map (·.id)) = true)
    (hKeys : st.actors.map Prod.fst = (allActors spec).map (·.id))
    (hActor : a ∈ allActors spec)
    (hReach : (lookupLabel st.actors a.id).reachable = true) :
    (lookupLabel (iterateClosure spec n st).actors a.id).reachable = true := by
  induction n generalizing st with
  | zero => exact hReach
  | succ k ih =>
    simp only [iterateClosure]
    apply ih
    · have h1 := iterateClosure_actor_keys spec 1 st
      simpa [iterateClosure] using h1.trans hKeys
    · rw [stepClosure_lookup_actor spec st a hUniq hKeys hActor]
      exact stepActorLabel_preserves_reach spec st a (lookupLabel st.actors a.id) hReach

-- Forward direction: `reachable = true` in `runClosure` implies explicit `PipePath`

private theorem stepVolLabel_noBridge_const (spec : SystemSpec) (st : TaintState)
    (hNoVolBridge : NoVolumeReachBridge spec) (vid : String) (cur : TaintLabel) :
    stepVolLabel spec st vid cur = cur := by
  unfold stepVolLabel
  have h1 : (allActors spec).foldl (fun acc a =>
      a.mounts.foldl (fun acc2 m =>
        if m.volumeId == vid && m.intent.writesPersistentVolume then
          acc2.merge (lookupLabel st.actors a.id)
        else acc2) acc) cur = cur := by
    have hGen : ∀ (as : List Actor) (c : TaintLabel),
        (∀ a ∈ as, ∀ m ∈ a.mounts, m.intent.writesPersistentVolume = false) →
        as.foldl (fun acc a =>
          a.mounts.foldl (fun acc2 m =>
            if m.volumeId == vid && m.intent.writesPersistentVolume then
              acc2.merge (lookupLabel st.actors a.id)
            else acc2) acc) c = c := by
      intro as
      induction as with
      | nil => intro c _; rfl
      | cons a tl ih =>
        intro c hAll
        simp only [List.foldl_cons]
        have hM : ∀ (ms : List MountSpec) (c2 : TaintLabel),
            (∀ m ∈ ms, m.intent.writesPersistentVolume = false) →
            ms.foldl (fun acc2 m =>
              if m.volumeId == vid && m.intent.writesPersistentVolume then
                acc2.merge (lookupLabel st.actors a.id)
              else acc2) c2 = c2 := by
          intro ms
          induction ms with
          | nil => intro c2 _; rfl
          | cons m mtl ihm =>
            intro c2 hmAll
            simp only [List.foldl_cons, hmAll m List.mem_cons_self, Bool.and_false,
              Bool.false_eq_true, ↓reduceIte]
            exact ihm c2 (fun m' hm' => hmAll m' (List.mem_cons_of_mem _ hm'))
        rw [hM a.mounts c (hAll a List.mem_cons_self)]
        exact ih c (fun a' ha' => hAll a' (List.mem_cons_of_mem _ ha'))
    exact hGen (allActors spec) cur hNoVolBridge.1
  rw [h1, hNoVolBridge.2]
  rfl

private theorem lookupLabel_reachable_false_of_all (entries : List (String × TaintLabel))
    (hAll : ∀ p ∈ entries, p.2.reachable = false) (id : String) :
    (lookupLabel entries id).reachable = false := by
  unfold lookupLabel
  cases hFind : entries.find? (fun p => p.1 == id) with
  | none => rfl
  | some p => exact hAll p (List.mem_of_find?_eq_some hFind)

private theorem lookupLabel_reachable_imp (entries : List (String × TaintLabel))
    (P : String → Prop)
    (hAll : ∀ p ∈ entries, p.2.reachable = true → P p.1)
    (id : String) (hReach : (lookupLabel entries id).reachable = true) :
    P id := by
  unfold lookupLabel at hReach
  cases hFind : entries.find? (fun p => p.1 == id) with
  | none => rw [hFind] at hReach; cases hReach
  | some p =>
    rw [hFind] at hReach
    have hMem := List.mem_of_find?_eq_some hFind
    have hEq : p.1 = id := beq_iff_eq.mp (by simpa using List.find?_some hFind)
    exact hEq ▸ hAll p hMem hReach

private theorem iterateClosure_reachable_implies_pipePath
    (spec : SystemSpec) (n : Nat)
    (hNoVolBridge : NoVolumeReachBridge spec) :
    let st := iterateClosure spec n (initTaintState spec)
    (∀ p ∈ st.vols, p.2.reachable = false) ∧
    (∀ p ∈ st.actors, p.2.reachable = true → PipePath spec spec.workspace.id p.1) := by
  have hStep : ∀ (st : TaintState),
      (∀ p ∈ st.vols, p.2.reachable = false) →
      (∀ p ∈ st.actors, p.2.reachable = true → PipePath spec spec.workspace.id p.1) →
      (∀ p ∈ (stepClosure spec st).vols, p.2.reachable = false) ∧
      (∀ p ∈ (stepClosure spec st).actors, p.2.reachable = true → PipePath spec spec.workspace.id p.1) := by
    intro st hVols hActs
    constructor
    · intro p hp
      unfold stepClosure at hp
      rcases List.mem_map.mp hp with ⟨v, hv, rfl⟩
      dsimp only
      rw [stepVolLabel_noBridge_const spec st hNoVolBridge v.1 v.2]
      exact hVols v hv
    · intro p hp hReach
      unfold stepClosure at hp
      rcases List.mem_map.mp hp with ⟨q, hq, rfl⟩
      dsimp only at hReach ⊢
      cases hFind : (allActors spec).find? (fun a => a.id == q.1) with
      | none =>
        rw [hFind] at hReach
        exact hActs q hq hReach
      | some a =>
        rw [hFind] at hReach
        dsimp only at hReach
        have hAid : a.id = q.1 := beq_iff_eq.mp (by simpa using List.find?_some hFind)
        unfold stepActorLabel at hReach
        have hAfterMounts : (a.mounts.foldl (fun acc m =>
            if m.intent.readsVolume then acc.merge (lookupLabel st.vols m.volumeId) else acc) q.2).reachable = q.2.reachable := by
          have hGen : ∀ (ms : List MountSpec) (c : TaintLabel),
              (ms.foldl (fun acc m =>
                if m.intent.readsVolume then acc.merge (lookupLabel st.vols m.volumeId) else acc) c).reachable = c.reachable := by
            intro ms
            induction ms with
            | nil => intro c; rfl
            | cons m mtl ih =>
              intro c
              simp only [List.foldl_cons]
              rw [ih]
              split
              · simp [TaintLabel.merge, lookupLabel_reachable_false_of_all st.vols hVols m.volumeId]
              · rfl
          exact hGen a.mounts q.2
        have hAfterLeases : (spec.activeLeases.foldl (fun acc l =>
            if l.holder == a.id then
              acc.merge (lookupLabel st.vols l.volumeId)
            else acc)
            (a.mounts.foldl (fun acc m =>
              if m.intent.readsVolume then acc.merge (lookupLabel st.vols m.volumeId) else acc) q.2)).reachable = q.2.reachable := by
          rw [hNoVolBridge.2]
          exact hAfterMounts
        have hPipes : ∀ (ps : List PipeSpec) (c : TaintLabel),
            (∀ p ∈ ps, p ∈ spec.pipes) →
            (c.reachable = true → PipePath spec spec.workspace.id a.id) →
            (ps.foldl (fun acc p =>
              let acc1 := if p.fromActor == a.id then acc.merge (lookupLabel st.actors p.toActor) else acc
              if p.toActor == a.id then acc1.merge (lookupLabel st.actors p.fromActor) else acc1) c).reachable = true →
            PipePath spec spec.workspace.id a.id := by
          intro ps
          induction ps with
          | nil => intro c _ hc h; exact hc h
          | cons p ptl ih =>
            intro c hSub hc h
            simp only [List.foldl_cons] at h
            apply ih _ (fun p' hp' => hSub p' (List.mem_cons_of_mem _ hp')) _ h
            intro hStepR
            have hpIn : p ∈ spec.pipes := hSub p List.mem_cons_self
            have h1 : (if p.fromActor == a.id then c.merge (lookupLabel st.actors p.toActor) else c).reachable = true →
                PipePath spec spec.workspace.id a.id := by
              by_cases hf : p.fromActor = a.id
              · simp only [beq_iff_eq.mpr hf, ↓reduceIte, TaintLabel.merge, Bool.or_eq_true]
                rintro (hcR | hToR)
                · exact hc hcR
                · have hToPath := lookupLabel_reachable_imp st.actors _ hActs p.toActor hToR
                  exact pipePath_snoc hToPath ⟨p, hpIn, Or.inr ⟨hf, rfl⟩⟩
              · simp only [beq_false_of_ne hf, Bool.false_eq_true, ↓reduceIte]
                exact hc
            by_cases ht : p.toActor = a.id
            · simp only [beq_iff_eq.mpr ht, ↓reduceIte, TaintLabel.merge, Bool.or_eq_true] at hStepR
              rcases hStepR with h1R | hFromR
              · exact h1 h1R
              · have hFromPath := lookupLabel_reachable_imp st.actors _ hActs p.fromActor hFromR
                exact pipePath_snoc hFromPath ⟨p, hpIn, Or.inl ⟨rfl, ht⟩⟩
            · simp only [beq_false_of_ne ht, Bool.false_eq_true, ↓reduceIte] at hStepR
              exact h1 hStepR
        have hPathA := hPipes spec.pipes _ (fun _ hp' => hp') (fun hcR => by
          rw [hAfterLeases] at hcR
          rw [hAid]
          exact hActs q hq hcR) hReach
        exact hAid ▸ hPathA
  have hIter : ∀ (k : Nat) (st : TaintState),
      (∀ p ∈ st.vols, p.2.reachable = false) →
      (∀ p ∈ st.actors, p.2.reachable = true → PipePath spec spec.workspace.id p.1) →
      (∀ p ∈ (iterateClosure spec k st).vols, p.2.reachable = false) ∧
      (∀ p ∈ (iterateClosure spec k st).actors, p.2.reachable = true → PipePath spec spec.workspace.id p.1) := by
    intro k
    induction k with
    | zero => intro st hv ha; exact ⟨hv, ha⟩
    | succ m ih =>
      intro st hv ha
      simp only [iterateClosure]
      have ⟨hv', ha'⟩ := hStep st hv ha
      exact ih (stepClosure spec st) hv' ha'
  apply hIter n (initTaintState spec)
  · intro p hp
    unfold initTaintState at hp
    rcases List.mem_map.mp hp with ⟨v, _, rfl⟩
    rfl
  · intro p hp hReach
    unfold initTaintState at hp
    rcases List.mem_map.mp hp with ⟨a, _, rfl⟩
    dsimp only at hReach ⊢
    have hEq : a.id = spec.workspace.id := beq_iff_eq.mp hReach
    rw [hEq]
    exact PipePath.refl _

-- Backward direction: explicit `PipePath` implies `reachable = true` in `runClosure`

private inductive PipeWalk (spec : SystemSpec) : String → String → List String → Prop where
  | single (u : String) : PipeWalk spec u u [u]
  | cons {u v w : String} {tl : List String} :
      PipeAdj spec u v → PipeWalk spec v w tl → PipeWalk spec u w (u :: tl)

private def UniqueIds : List String → Prop
  | [] => True
  | x :: xs => x ∉ xs ∧ UniqueIds xs

private theorem pipePath_to_walk {spec : SystemSpec} {u w : String} (h : PipePath spec u w) :
    ∃ vs, PipeWalk spec u w vs := by
  induction h with
  | refl u => exact ⟨[u], PipeWalk.single u⟩
  | step hadj _ ih =>
    rcases ih with ⟨vs, hwalk⟩
    exact ⟨_ :: vs, PipeWalk.cons hadj hwalk⟩

private theorem pipeWalk_mem_start {spec : SystemSpec} {u w : String} {vs : List String}
    (h : PipeWalk spec u w vs) : u ∈ vs := by
  cases h <;> exact List.mem_cons_self

private theorem pipeWalk_suffix {spec : SystemSpec} {u w x : String} {vs : List String}
    (h : PipeWalk spec u w vs) (hx : x ∈ vs) :
    ∃ vs', PipeWalk spec x w vs' ∧ vs'.length ≤ vs.length ∧ (∀ y ∈ vs', y ∈ vs) := by
  induction h with
  | single u =>
    simp only [List.mem_singleton] at hx
    subst hx
    exact ⟨[x], PipeWalk.single x, Nat.le_refl _, fun _ hy => hy⟩
  | cons hadj htl ih =>
    simp only [List.mem_cons] at hx
    rcases hx with rfl | hxTl
    · exact ⟨_ :: _, PipeWalk.cons hadj htl, Nat.le_refl _, fun _ hy => hy⟩
    · rcases ih hxTl with ⟨vs', hw', hlen, hsub⟩
      exact ⟨vs', hw', Nat.le_succ_of_le hlen, fun y hy => List.mem_cons_of_mem _ (hsub y hy)⟩

private theorem pipeWalk_shorten {spec : SystemSpec} :
    ∀ (m : Nat) (u w : String) (vs : List String),
      vs.length ≤ m → PipeWalk spec u w vs →
      ∃ vs', PipeWalk spec u w vs' ∧ UniqueIds vs' ∧ (∀ y ∈ vs', y ∈ vs) := by
  intro m
  induction m with
  | zero =>
    intro u w vs hlen hw
    cases hw <;> simp at hlen
  | succ k ih =>
    intro u w vs hlen hw
    cases hw with
    | single u =>
      exact ⟨[u], PipeWalk.single u, ⟨by simp, trivial⟩, fun _ hy => hy⟩
    | @cons _ v _ tl hadj htl =>
      simp only [List.length_cons] at hlen
      by_cases hu : u ∈ tl
      · rcases pipeWalk_suffix htl hu with ⟨vs1, hw1, hlen1, hsub1⟩
        have hlen1' : vs1.length ≤ k := Nat.le_trans hlen1 (Nat.le_of_succ_le_succ hlen)
        rcases ih u w vs1 hlen1' hw1 with ⟨vs', hw', huniq', hsub'⟩
        exact ⟨vs', hw', huniq', fun y hy => List.mem_cons_of_mem _ (hsub1 y (hsub' y hy))⟩
      · rcases ih v w tl (Nat.le_of_succ_le_succ hlen) htl with ⟨tl', htl', huniqTl', hsubTl'⟩
        have huNotIn : u ∉ tl' := fun h => hu (hsubTl' u h)
        exact ⟨u :: tl', PipeWalk.cons hadj htl', ⟨huNotIn, huniqTl'⟩, fun y hy => by
          simp only [List.mem_cons] at hy
          rcases hy with rfl | hy'
          · exact List.mem_cons_self
          · exact List.mem_cons_of_mem _ (hsubTl' y hy')⟩

private theorem uniqueIds_length_le :
    ∀ (xs ys : List String), UniqueIds xs → (∀ x ∈ xs, x ∈ ys) → xs.length ≤ ys.length := by
  intro xs
  induction xs with
  | nil => intro _ _ _; exact Nat.zero_le _
  | cons hd tl ih =>
    intro ys hU hSub
    obtain ⟨hNotIn, hTlU⟩ := hU
    have hHdIn : hd ∈ ys := hSub hd List.mem_cons_self
    let ys' := ys.erase hd
    have hSub' : ∀ x ∈ tl, x ∈ ys' := by
      intro x hx
      have hxIn : x ∈ ys := hSub x (List.mem_cons_of_mem _ hx)
      have hxNe : x ≠ hd := fun h => hNotIn (h ▸ hx)
      exact (List.mem_erase_of_ne hxNe).mpr hxIn
    have hLen := ih ys' hTlU hSub'
    have hErase : ys'.length = ys.length - 1 := List.length_erase_of_mem hHdIn
    have hPos : 0 < ys.length := List.length_pos_of_mem hHdIn
    simp only [List.length_cons]
    omega

private theorem pipeWalk_all_in_actors (spec : SystemSpec)
    (hWf : checkWellFormed spec = true) :
    ∀ {u w : String} {vs : List String},
      PipeWalk spec u w vs → u ∈ (allActors spec).map (·.id) →
      ∀ y ∈ vs, y ∈ (allActors spec).map (·.id) := by
  simp only [checkWellFormed, Bool.and_eq_true, List.all_eq_true] at hWf
  have hPipesWf := hWf.2
  intro u w vs hw
  induction hw with
  | single u =>
    intro hu y hy
    simp only [List.mem_singleton] at hy
    exact hy ▸ hu
  | @cons u v w tl hadj _ ih =>
    intro hu y hy
    simp only [List.mem_cons] at hy
    rcases hy with rfl | hyTl
    · exact hu
    · have hv : v ∈ (allActors spec).map (·.id) := by
        rcases hadj with ⟨p, hp, ⟨_, rfl⟩ | ⟨rfl, _⟩⟩
        · exact List.mem_of_elem_eq_true (hPipesWf p hp).2
        · exact List.mem_of_elem_eq_true (hPipesWf p hp).1
      exact ih hv y hyTl

private theorem iterateClosure_succ_eq (spec : SystemSpec) (n : Nat) (st : TaintState) :
    iterateClosure spec (n + 1) st = stepClosure spec (iterateClosure spec n st) := by
  induction n generalizing st with
  | zero => rfl
  | succ k ih =>
    simp only [iterateClosure]
    exact ih (stepClosure spec st)

private theorem pipeWalk_reaches_in_steps (spec : SystemSpec)
    (hWf : checkWellFormed spec = true) :
    ∀ {u w : String} {vs : List String},
      PipeWalk spec u w vs →
      u ∈ (allActors spec).map (·.id) →
      ∀ (n : Nat),
        (lookupLabel (iterateClosure spec n (initTaintState spec)).actors u).reachable = true →
        (lookupLabel (iterateClosure spec (n + (vs.length - 1)) (initTaintState spec)).actors w).reachable = true := by
  have hWfCopy := hWf
  simp only [checkWellFormed, Bool.and_eq_true] at hWf
  have hUniq : allValidAndUnique ((allActors spec).map (·.id)) = true := hWf.1.1.1.1.1
  intro u w vs hw
  induction hw with
  | single u =>
    intro _ n hStart
    simpa using hStart
  | @cons u v w tl hadj htl ih =>
    intro hu n hStart
    have hAllIn := pipeWalk_all_in_actors spec hWfCopy (PipeWalk.cons hadj htl) hu
    have hvIn : v ∈ (allActors spec).map (·.id) := hAllIn v (List.mem_cons_of_mem _ (pipeWalk_mem_start htl))
    rcases List.mem_map.mp hvIn with ⟨av, havMem, havId⟩
    have hKeysN : (iterateClosure spec n (initTaintState spec)).actors.map Prod.fst =
        (allActors spec).map (·.id) := by
      rw [iterateClosure_actor_keys]
      unfold initTaintState
      rw [List.map_map]
      rfl
    have hReachV : (lookupLabel (iterateClosure spec (n + 1) (initTaintState spec)).actors v).reachable = true := by
      rw [iterateClosure_succ_eq, ← havId,
        stepClosure_lookup_actor spec (iterateClosure spec n (initTaintState spec)) av hUniq hKeysN havMem]
      exact stepActorLabel_pipe_propagates_reach spec _ av _ u (havId.symm ▸ hadj) hStart
    have hPos : 1 ≤ tl.length := List.length_pos_of_mem (pipeWalk_mem_start htl)
    have hLenEq : n + ((u :: tl).length - 1) = (n + 1) + (tl.length - 1) := by
      simp only [List.length_cons]
      omega
    rw [hLenEq]
    exact ih hvIn (n + 1) hReachV

/-- Pipe reachability soundness & completeness (§4 Invariant #1): in any well-formed spec without
    volume-mediated persistent write or permanent lease bridges, an actor `a` is marked
    `reachable = true` in `runClosure spec` if and only if there is an explicit undirected path of
    declared `spec.pipes` connecting `spec.workspace.id` to `a.id`. -/
theorem pipe_reachability_requires_path
    (spec : SystemSpec) (a : Actor)
    (hWf : checkWellFormed spec = true)
    (hNoVolBridge : NoVolumeReachBridge spec)
    (hActor : a ∈ allActors spec) :
    (lookupLabel (runClosure spec).actors a.id).reachable = true ↔
      PipePath spec spec.workspace.id a.id := by
  constructor
  · intro hReach
    have hFwd := (iterateClosure_reachable_implies_pipePath spec
      ((allActors spec).length + spec.volumes.length) hNoVolBridge).2
    exact lookupLabel_reachable_imp _ _ hFwd a.id hReach
  · intro hPath
    have hWfCopy := hWf
    simp only [checkWellFormed, Bool.and_eq_true] at hWf
    have hUniq : allValidAndUnique ((allActors spec).map (·.id)) = true := hWf.1.1.1.1.1
    have hWsMem : { id := spec.workspace.id
                    integrity := spec.workspace.integrity
                    hasIngress := false
                    egress := spec.workspace.egress
                    mounts := spec.workspace.mounts
                    secrets := spec.workspace.secrets } ∈ allActors spec := by
      unfold allActors; exact List.mem_cons_self
    have hWsIn : spec.workspace.id ∈ (allActors spec).map (·.id) :=
      List.mem_map.mpr ⟨_, hWsMem, rfl⟩
    rcases pipePath_to_walk hPath with ⟨vs, hwalk⟩
    rcases pipeWalk_shorten vs.length spec.workspace.id a.id vs (Nat.le_refl _) hwalk with
      ⟨vs', hwalk', huniq', _⟩
    have hSub : ∀ y ∈ vs', y ∈ (allActors spec).map (·.id) :=
      pipeWalk_all_in_actors spec hWfCopy hwalk' hWsIn
    have hLenLe : vs'.length ≤ (allActors spec).length := by
      have h := uniqueIds_length_le vs' ((allActors spec).map (·.id)) huniq' hSub
      simpa [List.length_map] using h
    have hInitWs : (lookupLabel (initTaintState spec).actors spec.workspace.id).reachable = true := by
      have hL := lookupLabel_map_fst (allActors spec) (·.id)
        (fun x => { untrusted := x.integrity == .untrusted || x.hasIngress || x.egress == .unrestricted
                    sensitive := !x.secrets.isEmpty
                    reachable := x.id == spec.workspace.id }) hUniq _ hWsMem
      unfold initTaintState
      rw [hL]
      simp
    have hReachShort := pipeWalk_reaches_in_steps spec hWfCopy hwalk' hWsIn 0 hInitWs
    simp only [Nat.zero_add] at hReachShort
    have hStepLe : vs'.length - 1 ≤ (allActors spec).length + spec.volumes.length := by omega
    let rem := ((allActors spec).length + spec.volumes.length) - (vs'.length - 1)
    have hSum : (vs'.length - 1) + rem = (allActors spec).length + spec.volumes.length := by omega
    have hIterAdd : ∀ (m k : Nat) (st : TaintState),
        iterateClosure spec (m + k) st = iterateClosure spec k (iterateClosure spec m st) := by
      intro m
      induction m with
      | zero => intro k st; simp [iterateClosure]
      | succ j ih =>
        intro k st
        rw [Nat.succ_add]
        simp only [iterateClosure]
        exact ih k (stepClosure spec st)
    rw [runClosure_eq_iterate, ← hSum, hIterAdd]
    apply iterateClosure_preserves_reach spec rem _ a hUniq _ hActor hReachShort
    rw [iterateClosure_actor_keys]
    unfold initTaintState
    rw [List.map_map]
    rfl

-- Secret Non-Interference helpers & theorem

private theorem stripSecret_allActors (spec : SystemSpec) (secId : String) :
    allActors (stripSecret spec secId) =
      (allActors spec).map (fun a => { a with secrets := a.secrets.filter (· != secId) }) := by
  unfold allActors stripSecret
  simp [List.map_map]

private theorem stripSecret_actorIds (spec : SystemSpec) (secId : String) :
    (allActors (stripSecret spec secId)).map (·.id) = (allActors spec).map (·.id) := by
  rw [stripSecret_allActors, List.map_map]
  rfl

private theorem filter_ne_eq_self (xs : List String) (s : String) (hNotIn : s ∉ xs) :
    xs.filter (· != s) = xs := by
  induction xs with
  | nil => rfl
  | cons hd tl ih =>
    have hNe : hd ≠ s := fun h => hNotIn (h ▸ List.mem_cons_self)
    have hTl : s ∉ tl := fun h => hNotIn (List.mem_cons_of_mem _ h)
    simp [bne_iff_ne.mpr hNe, ih hTl]

private theorem iterateClosure_vols_noBridge (spec : SystemSpec) (n : Nat)
    (hNoVolBridge : NoVolumeReachBridge spec) :
    (iterateClosure spec n (initTaintState spec)).vols = (initTaintState spec).vols := by
  have hStep : ∀ (st : TaintState), (stepClosure spec st).vols = st.vols := by
    intro st
    unfold stepClosure
    dsimp only
    induction st.vols with
    | nil => rfl
    | cons hd tl ih =>
      simp only [List.map_cons, stepVolLabel_noBridge_const spec st hNoVolBridge hd.1 hd.2]
      exact congrArg (hd :: ·) ih
  have hIter : ∀ (k : Nat) (st : TaintState), (iterateClosure spec k st).vols = st.vols := by
    intro k
    induction k with
    | zero => intro _; rfl
    | succ m ih =>
      intro st
      simp only [iterateClosure]
      rw [ih, hStep]
  exact hIter n (initTaintState spec)

private theorem stripSecret_noVolBridge (spec : SystemSpec) (secId : String)
    (hNoVolBridge : NoVolumeReachBridge spec) :
    NoVolumeReachBridge (stripSecret spec secId) := by
  refine ⟨?_, hNoVolBridge.2⟩
  intro a ha m hm
  rw [stripSecret_allActors] at ha
  rcases List.mem_map.mp ha with ⟨a0, ha0, rfl⟩
  exact hNoVolBridge.1 a0 ha0 m hm

private theorem iterateClosure_component_noninterference
    (spec : SystemSpec) (secId : String)
    (hWf : checkWellFormed spec = true)
    (hNoVolBridge : NoVolumeReachBridge spec)
    (hNoSec : ∀ a ∈ allActors spec, PipePath spec spec.workspace.id a.id → secId ∉ a.secrets) :
    ∀ (n : Nat) (a : Actor), a ∈ allActors spec → PipePath spec spec.workspace.id a.id →
      lookupLabel (iterateClosure spec n (initTaintState spec)).actors a.id =
        lookupLabel (iterateClosure (stripSecret spec secId) n
          (initTaintState (stripSecret spec secId))).actors a.id := by
  have hUniq : allValidAndUnique ((allActors spec).map (·.id)) = true := by
    simp only [checkWellFormed, Bool.and_eq_true] at hWf
    exact hWf.1.1.1.1.1
  have hUniq2 : allValidAndUnique ((allActors (stripSecret spec secId)).map (·.id)) = true := by
    rw [stripSecret_actorIds]; exact hUniq
  have hPipesWf : ∀ p ∈ spec.pipes,
      p.fromActor ∈ (allActors spec).map (·.id) ∧ p.toActor ∈ (allActors spec).map (·.id) := by
    simp only [checkWellFormed, Bool.and_eq_true, List.all_eq_true] at hWf
    intro p hp
    exact ⟨List.mem_of_elem_eq_true (hWf.2 p hp).1, List.mem_of_elem_eq_true (hWf.2 p hp).2⟩
  intro n
  induction n with
  | zero =>
    intro a ha hPath
    simp only [iterateClosure]
    have ha' : { a with secrets := a.secrets.filter (· != secId) } ∈ allActors (stripSecret spec secId) := by
      rw [stripSecret_allActors]; exact List.mem_map_of_mem ha
    have hL1 := lookupLabel_map_fst (allActors spec) (·.id)
      (fun x => { untrusted := x.integrity == .untrusted || x.hasIngress || x.egress == .unrestricted
                  sensitive := !x.secrets.isEmpty
                  reachable := x.id == spec.workspace.id }) hUniq a ha
    have hL2 := lookupLabel_map_fst (allActors (stripSecret spec secId)) (·.id)
      (fun x => { untrusted := x.integrity == .untrusted || x.hasIngress || x.egress == .unrestricted
                  sensitive := !x.secrets.isEmpty
                  reachable := x.id == (stripSecret spec secId).workspace.id }) hUniq2
      { a with secrets := a.secrets.filter (· != secId) } ha'
    unfold initTaintState
    rw [hL1]
    dsimp only at hL2
    rw [hL2]
    have hFilt := filter_ne_eq_self a.secrets secId (hNoSec a ha hPath)
    simp [stripSecret, hFilt]
  | succ k ih =>
    intro a ha hPath
    rw [iterateClosure_succ_eq, iterateClosure_succ_eq]
    have ha' : { a with secrets := a.secrets.filter (· != secId) } ∈ allActors (stripSecret spec secId) := by
      rw [stripSecret_allActors]; exact List.mem_map_of_mem ha
    have hKeys1 : (iterateClosure spec k (initTaintState spec)).actors.map Prod.fst =
        (allActors spec).map (·.id) := by
      rw [iterateClosure_actor_keys]; unfold initTaintState; rw [List.map_map]; rfl
    have hKeys2 : (iterateClosure (stripSecret spec secId) k
        (initTaintState (stripSecret spec secId))).actors.map Prod.fst =
        (allActors (stripSecret spec secId)).map (·.id) := by
      rw [iterateClosure_actor_keys]; unfold initTaintState; rw [List.map_map]; rfl
    rw [stepClosure_lookup_actor spec _ a hUniq hKeys1 ha]
    have hStep2 := stepClosure_lookup_actor (stripSecret spec secId)
      (iterateClosure (stripSecret spec secId) k (initTaintState (stripSecret spec secId)))
      { a with secrets := a.secrets.filter (· != secId) } hUniq2 hKeys2 ha'
    dsimp only at hStep2
    rw [hStep2]
    have hCurEq : lookupLabel (iterateClosure spec k (initTaintState spec)).actors a.id =
        lookupLabel (iterateClosure (stripSecret spec secId) k
          (initTaintState (stripSecret spec secId))).actors a.id := ih a ha hPath
    have hVolsEq : (iterateClosure spec k (initTaintState spec)).vols =
        (iterateClosure (stripSecret spec secId) k (initTaintState (stripSecret spec secId))).vols := by
      rw [iterateClosure_vols_noBridge spec k hNoVolBridge,
        iterateClosure_vols_noBridge (stripSecret spec secId) k (stripSecret_noVolBridge spec secId hNoVolBridge)]
      rfl
    unfold stepActorLabel
    dsimp only [stripSecret]
    rw [hCurEq, hVolsEq]
    have hFoldPipes : ∀ (ps : List PipeSpec) (acc : TaintLabel),
        (∀ p ∈ ps, p ∈ spec.pipes) →
        ps.foldl (fun acc p =>
          let acc1 := if p.fromActor == a.id then
            acc.merge (lookupLabel (iterateClosure spec k (initTaintState spec)).actors p.toActor) else acc
          if p.toActor == a.id then
            acc1.merge (lookupLabel (iterateClosure spec k (initTaintState spec)).actors p.fromActor) else acc1) acc =
        ps.foldl (fun acc p =>
          let acc1 := if p.fromActor == a.id then
            acc.merge (lookupLabel (iterateClosure (stripSecret spec secId) k
              (initTaintState (stripSecret spec secId))).actors p.toActor) else acc
          if p.toActor == a.id then
            acc1.merge (lookupLabel (iterateClosure (stripSecret spec secId) k
              (initTaintState (stripSecret spec secId))).actors p.fromActor) else acc1) acc := by
      intro ps
      induction ps with
      | nil => intro _ _; rfl
      | cons p ptl ihp =>
        intro acc hSub
        simp only [List.foldl_cons]
        have hpIn : p ∈ spec.pipes := hSub p List.mem_cons_self
        have hEq1 : (if p.fromActor == a.id then
              acc.merge (lookupLabel (iterateClosure spec k (initTaintState spec)).actors p.toActor) else acc) =
            (if p.fromActor == a.id then
              acc.merge (lookupLabel (iterateClosure (stripSecret spec secId) k
                (initTaintState (stripSecret spec secId))).actors p.toActor) else acc) := by
          by_cases hf : p.fromActor = a.id
          · simp only [beq_iff_eq.mpr hf, ↓reduceIte]
            rcases List.mem_map.mp (hPipesWf p hpIn).2 with ⟨b, hbMem, hbId⟩
            have hPathB : PipePath spec spec.workspace.id b.id :=
              pipePath_snoc hPath ⟨p, hpIn, Or.inl ⟨hf, hbId.symm⟩⟩
            rw [← hbId, ih b hbMem hPathB]
          · simp only [beq_false_of_ne hf, Bool.false_eq_true, ↓reduceIte]
        rw [hEq1]
        have hEq2 : (if p.toActor == a.id then
              (if p.fromActor == a.id then
                acc.merge (lookupLabel (iterateClosure (stripSecret spec secId) k
                  (initTaintState (stripSecret spec secId))).actors p.toActor) else acc).merge
                (lookupLabel (iterateClosure spec k (initTaintState spec)).actors p.fromActor)
            else if p.fromActor == a.id then
              acc.merge (lookupLabel (iterateClosure (stripSecret spec secId) k
                (initTaintState (stripSecret spec secId))).actors p.toActor) else acc) =
            (if p.toActor == a.id then
              (if p.fromActor == a.id then
                acc.merge (lookupLabel (iterateClosure (stripSecret spec secId) k
                  (initTaintState (stripSecret spec secId))).actors p.toActor) else acc).merge
                (lookupLabel (iterateClosure (stripSecret spec secId) k
                  (initTaintState (stripSecret spec secId))).actors p.fromActor)
            else if p.fromActor == a.id then
              acc.merge (lookupLabel (iterateClosure (stripSecret spec secId) k
                (initTaintState (stripSecret spec secId))).actors p.toActor) else acc) := by
          by_cases ht : p.toActor = a.id
          · simp only [beq_iff_eq.mpr ht, ↓reduceIte]
            rcases List.mem_map.mp (hPipesWf p hpIn).1 with ⟨b, hbMem, hbId⟩
            have hPathB : PipePath spec spec.workspace.id b.id :=
              pipePath_snoc hPath ⟨p, hpIn, Or.inr ⟨hbId.symm, ht⟩⟩
            rw [← hbId, ih b hbMem hPathB]
          · simp only [beq_false_of_ne ht, Bool.false_eq_true, ↓reduceIte]
        rw [hEq2]
        exact ihp _ (fun p' hp' => hSub p' (List.mem_cons_of_mem _ hp'))
    exact hFoldPipes spec.pipes _ (fun _ hp' => hp')

/-- Secret non-interference (§4 Invariant #1): if a workspace and all components transitively
    reachable from it via declared `spec.pipes` do not list secret `secId` (with no volume-mediated
    write/lease bridges), then (1) `secId` is unreachable from the workspace in `runClosure spec`,
    and (2) `secId` cannot taint the workspace or any reachable component (removing `secId` from
    disconnected services leaves every reachable actor's taint label identical). -/
theorem secret_non_interference
    (spec : SystemSpec) (secId : String)
    (hWf : checkWellFormed spec = true)
    (hNoVolBridge : NoVolumeReachBridge spec)
    (hNoSec : ∀ a ∈ allActors spec, PipePath spec spec.workspace.id a.id → secId ∉ a.secrets) :
    (¬ ∃ a ∈ allActors spec,
      (lookupLabel (runClosure spec).actors a.id).reachable = true ∧ secId ∈ a.secrets) ∧
    (∀ a ∈ allActors spec, PipePath spec spec.workspace.id a.id →
      lookupLabel (runClosure spec).actors a.id =
        lookupLabel (runClosure (stripSecret spec secId)).actors a.id) := by
  constructor
  · rintro ⟨a, ha, hReach, hInSec⟩
    have hPath := (pipe_reachability_requires_path spec a hWf hNoVolBridge ha).mp hReach
    exact hNoSec a ha hPath hInSec
  · intro a ha hPath
    rw [runClosure_eq_iterate, runClosure_eq_iterate]
    have hLen : (allActors (stripSecret spec secId)).length = (allActors spec).length := by
      rw [stripSecret_allActors, List.length_map]
    rw [hLen]
    exact iterateClosure_component_noninterference spec secId hWf hNoVolBridge hNoSec
      ((allActors spec).length + spec.volumes.length) a ha hPath

/-- Unreachable secret non-tainting corollary (§4 Invariant #1): when all volumes are public (with
    no volume write/lease bridges) and no actor reachable from the workspace via `spec.pipes` lists
    any secret, the workspace's `sensitive` taint bit stays `false` regardless of secrets held by
    disconnected services. -/
theorem unreachable_secret_cannot_taint_workspace
    (spec : SystemSpec)
    (hWf : checkWellFormed spec = true)
    (hNoVolBridge : NoVolumeReachBridge spec)
    (hPubVols : ∀ v ∈ spec.volumes, v.sensitivity = .pub)
    (hNoReachSec : ∀ a ∈ allActors spec, PipePath spec spec.workspace.id a.id → a.secrets = []) :
    (lookupLabel (runClosure spec).actors spec.workspace.id).sensitive = false := by
  have hUniq : allValidAndUnique ((allActors spec).map (·.id)) = true := by
    simp only [checkWellFormed, Bool.and_eq_true] at hWf
    exact hWf.1.1.1.1.1
  have hPipesWf : ∀ p ∈ spec.pipes,
      p.fromActor ∈ (allActors spec).map (·.id) ∧ p.toActor ∈ (allActors spec).map (·.id) := by
    simp only [checkWellFormed, Bool.and_eq_true, List.all_eq_true] at hWf
    intro p hp
    exact ⟨List.mem_of_elem_eq_true (hWf.2 p hp).1, List.mem_of_elem_eq_true (hWf.2 p hp).2⟩
  have hVolSensFalse : ∀ (k : Nat) (vid : String),
      (lookupLabel (iterateClosure spec k (initTaintState spec)).vols vid).sensitive = false := by
    intro k vid
    rw [iterateClosure_vols_noBridge spec k hNoVolBridge]
    unfold initTaintState lookupLabel
    dsimp only
    cases hFind : (spec.volumes.map (fun v =>
        (v.id, ({ untrusted := v.integrity == .untrusted
                  sensitive := v.sensitivity == .sensitive
                  reachable := false } : TaintLabel)))).find? (fun p => p.1 == vid) with
    | none => rfl
    | some p =>
      rcases List.mem_map.mp (List.mem_of_find?_eq_some hFind) with ⟨v, hv, hEq⟩
      rw [← hEq]
      simp [hPubVols v hv]
  have hIter : ∀ (n : Nat) (a : Actor), a ∈ allActors spec → PipePath spec spec.workspace.id a.id →
      (lookupLabel (iterateClosure spec n (initTaintState spec)).actors a.id).sensitive = false := by
    intro n
    induction n with
    | zero =>
      intro a ha hPath
      simp only [iterateClosure]
      have hL := lookupLabel_map_fst (allActors spec) (·.id)
        (fun x => { untrusted := x.integrity == .untrusted || x.hasIngress || x.egress == .unrestricted
                    sensitive := !x.secrets.isEmpty
                    reachable := x.id == spec.workspace.id }) hUniq a ha
      unfold initTaintState
      rw [hL]
      simp [hNoReachSec a ha hPath]
    | succ k ih =>
      intro a ha hPath
      rw [iterateClosure_succ_eq]
      have hKeys : (iterateClosure spec k (initTaintState spec)).actors.map Prod.fst =
          (allActors spec).map (·.id) := by
        rw [iterateClosure_actor_keys]; unfold initTaintState; rw [List.map_map]; rfl
      rw [stepClosure_lookup_actor spec _ a hUniq hKeys ha]
      unfold stepActorLabel
      let fromMounts := a.mounts.foldl (fun acc m =>
          if m.intent.readsVolume then
            acc.merge (lookupLabel (iterateClosure spec k (initTaintState spec)).vols m.volumeId)
          else acc) (lookupLabel (iterateClosure spec k (initTaintState spec)).actors a.id)
      have h1 : fromMounts.sensitive = false := by
        have hGen : ∀ (ms : List MountSpec) (c : TaintLabel), c.sensitive = false →
            (ms.foldl (fun acc m =>
              if m.intent.readsVolume then
                acc.merge (lookupLabel (iterateClosure spec k (initTaintState spec)).vols m.volumeId)
              else acc) c).sensitive = false := by
          intro ms
          induction ms with
          | nil => intro c hc; exact hc
          | cons m mtl ihm =>
            intro c hc
            simp only [List.foldl_cons]
            apply ihm
            split
            · simp [TaintLabel.merge, hc, hVolSensFalse k m.volumeId]
            · exact hc
        exact hGen a.mounts _ (ih a ha hPath)
      let fromLeases := spec.activeLeases.foldl (fun (acc : TaintLabel) (l : ActiveLease) =>
          if l.holder == a.id then
            acc.merge (lookupLabel (iterateClosure spec k (initTaintState spec)).vols l.volumeId)
          else acc) fromMounts
      have h2 : fromLeases.sensitive = false := by
        have hGen : ∀ (ls : List ActiveLease) (c : TaintLabel), c.sensitive = false →
            (ls.foldl (fun acc l =>
              if l.holder == a.id then
                acc.merge (lookupLabel (iterateClosure spec k (initTaintState spec)).vols l.volumeId)
              else acc) c).sensitive = false := by
          intro ls
          induction ls with
          | nil => intro c hc; exact hc
          | cons l ltl ihl =>
            intro c hc
            simp only [List.foldl_cons]
            apply ihl
            split
            · simp [TaintLabel.merge, hc, hVolSensFalse k l.volumeId]
            · exact hc
        exact hGen spec.activeLeases fromMounts h1
      have h3 : ∀ (ps : List PipeSpec) (c : TaintLabel),
          (∀ p ∈ ps, p ∈ spec.pipes) → c.sensitive = false →
          (ps.foldl (fun acc p =>
            let acc1 := if p.fromActor == a.id then
              acc.merge (lookupLabel (iterateClosure spec k (initTaintState spec)).actors p.toActor) else acc
            if p.toActor == a.id then
              acc1.merge (lookupLabel (iterateClosure spec k (initTaintState spec)).actors p.fromActor) else acc1) c).sensitive = false := by
        intro ps
        induction ps with
        | nil => intro _ _ hc; exact hc
        | cons p ptl ihp =>
          intro c hSub hc
          simp only [List.foldl_cons]
          apply ihp _ (fun p' hp' => hSub p' (List.mem_cons_of_mem _ hp'))
          have hpIn := hSub p List.mem_cons_self
          let c1 := if p.fromActor == a.id then
            c.merge (lookupLabel (iterateClosure spec k (initTaintState spec)).actors p.toActor) else c
          have hc1 : c1.sensitive = false := by
            dsimp only [c1]
            by_cases hf : p.fromActor = a.id
            · simp only [beq_iff_eq.mpr hf, ↓reduceIte, TaintLabel.merge, hc, Bool.false_or]
              rcases List.mem_map.mp (hPipesWf p hpIn).2 with ⟨b, hbMem, hbId⟩
              rw [← hbId]
              exact ih b hbMem (pipePath_snoc hPath ⟨p, hpIn, Or.inl ⟨hf, hbId.symm⟩⟩)
            · simp only [beq_false_of_ne hf, Bool.false_eq_true, ↓reduceIte, hc]
          by_cases ht : p.toActor = a.id
          · simp only [beq_iff_eq.mpr ht, ↓reduceIte]
            show (c1.merge (lookupLabel (iterateClosure spec k (initTaintState spec)).actors p.fromActor)).sensitive = false
            simp only [TaintLabel.merge, hc1, Bool.false_or]
            rcases List.mem_map.mp (hPipesWf p hpIn).1 with ⟨b, hbMem, hbId⟩
            rw [← hbId]
            exact ih b hbMem (pipePath_snoc hPath ⟨p, hpIn, Or.inr ⟨hbId.symm, ht⟩⟩)
          · simp only [beq_false_of_ne ht, Bool.false_eq_true, ↓reduceIte]
            exact hc1
      exact h3 spec.pipes _ (fun _ hp' => hp') h2
  have hWsMem : { id := spec.workspace.id
                  integrity := spec.workspace.integrity
                  hasIngress := false
                  egress := spec.workspace.egress
                  mounts := spec.workspace.mounts
                  secrets := spec.workspace.secrets } ∈ allActors spec := by
    unfold allActors; exact List.mem_cons_self
  exact hIter ((allActors spec).length + spec.volumes.length) _ hWsMem (PipePath.refl _)

/-- Unrestricted egress taints `untrusted`: in any well-formed spec, every actor
    with `egress = .unrestricted` has `untrusted = true` in the transitive taint closure. -/
theorem unrestricted_egress_taints_untrusted
    (spec : SystemSpec) (a : Actor)
    (hWf : checkWellFormed spec = true)
    (hActor : a ∈ allActors spec)
    (hUnres : a.egress = .unrestricted) :
    (lookupLabel (runClosure spec).actors a.id).untrusted = true := by
  simp only [checkWellFormed, Bool.and_eq_true] at hWf
  have hUniq : allValidAndUnique ((allActors spec).map (·.id)) = true := hWf.1.1.1.1.1
  have hFoldUntr : ∀ {α : Type} (xs : List α) (f : TaintLabel → α → TaintLabel),
      (∀ acc x, acc.untrusted = true → (f acc x).untrusted = true) →
      ∀ init, init.untrusted = true → (xs.foldl f init).untrusted = true := by
    intro α xs f hMono
    induction xs with
    | nil => intro init hInit; exact hInit
    | cons hd tl ih =>
      intro init hInit
      simp only [List.foldl_cons]
      exact ih (f init hd) (hMono init hd hInit)
  have hStepUntr : ∀ (st : TaintState) (cur : TaintLabel),
      cur.untrusted = true → (stepActorLabel spec st a cur).untrusted = true := by
    intro st cur hCur
    unfold stepActorLabel
    let fromMounts := a.mounts.foldl (fun acc m =>
      if m.intent.readsVolume then acc.merge (lookupLabel st.vols m.volumeId) else acc) cur
    have h1 : fromMounts.untrusted = true := by
      apply hFoldUntr _ _ _ cur hCur
      intro acc m hAcc
      split
      · exact (taint_merge_monotone acc _).1 hAcc
      · exact hAcc
    let fromLeases := spec.activeLeases.foldl (fun (acc : TaintLabel) (l : ActiveLease) =>
      if l.holder == a.id then acc.merge (lookupLabel st.vols l.volumeId) else acc) fromMounts
    have h2 : fromLeases.untrusted = true := by
      apply hFoldUntr _ _ _ fromMounts h1
      intro acc l hAcc
      split
      · exact (taint_merge_monotone acc _).1 hAcc
      · exact hAcc
    apply hFoldUntr _ _ _ fromLeases h2
    intro acc p hAcc
    let acc1 := if p.fromActor == a.id then acc.merge (lookupLabel st.actors p.toActor) else acc
    have hAcc1 : acc1.untrusted = true := by
      dsimp only [acc1]
      split
      · exact (taint_merge_monotone acc _).1 hAcc
      · exact hAcc
    by_cases ht : p.toActor = a.id
    · simp only [beq_iff_eq.mpr ht, ↓reduceIte]
      exact (taint_merge_monotone acc1 _).1 hAcc1
    · simp only [beq_false_of_ne ht, Bool.false_eq_true, ↓reduceIte]
      exact hAcc1
  have hIterUntr : ∀ (n : Nat) (st : TaintState),
      st.actors.map Prod.fst = (allActors spec).map (·.id) →
      (lookupLabel st.actors a.id).untrusted = true →
      (lookupLabel (iterateClosure spec n st).actors a.id).untrusted = true := by
    intro n
    induction n with
    | zero => intro _ _ hU; exact hU
    | succ k ih =>
      intro st hKeys hU
      simp only [iterateClosure]
      apply ih
      · have h1 := iterateClosure_actor_keys spec 1 st
        simpa [iterateClosure] using h1.trans hKeys
      · rw [stepClosure_lookup_actor spec st a hUniq hKeys hActor]
        exact hStepUntr st (lookupLabel st.actors a.id) hU
  have hInitUntr : (lookupLabel (initTaintState spec).actors a.id).untrusted = true := by
    have hL := lookupLabel_map_fst (allActors spec) (·.id)
      (fun x => { untrusted := x.integrity == .untrusted || x.hasIngress || x.egress == .unrestricted
                  sensitive := !x.secrets.isEmpty
                  reachable := x.id == spec.workspace.id }) hUniq a hActor
    unfold initTaintState
    rw [hL]
    simp [hUnres]
  rw [runClosure_eq_iterate]
  apply hIterUntr ((allActors spec).length + spec.volumes.length) (initTaintState spec) _ hInitUntr
  unfold initTaintState
  rw [List.map_map]
  rfl

-- Ephemeral SessionGrant Soundness Theorems

/-- An active ephemeral `SessionGrant` never admits unrestricted egress. -/
theorem admit_session_forbids_unrestricted
    (spec : SystemSpec) (sg : SessionGrant) (computedHash : String) (overrideSigValid : Bool)
    (hSg : spec.sessionGrant = some sg)
    (hAdmit : admitWorkspace spec computedHash overrideSigValid = true) :
    spec.workspace.egress ≠ .unrestricted := by
  intro hUnres
  simp only [admitWorkspace, Bool.and_eq_true] at hAdmit
  have hSess := hAdmit.1.2
  simp [checkSessionGrant, hSg, hUnres] at hSess

/-- Any worker box running under an ephemeral `SessionGrant` (`isWorker = true`) is strictly
    offline (`egress = .none`) and receives zero secrets. -/
theorem admit_session_worker_strictly_offline
    (spec : SystemSpec) (sg : SessionGrant) (computedHash : String) (overrideSigValid : Bool)
    (hSg : spec.sessionGrant = some sg)
    (hWorker : sg.isWorker = true)
    (hAdmit : admitWorkspace spec computedHash overrideSigValid = true) :
    spec.workspace.egress = .none ∧ spec.workspace.secrets = [] := by
  simp only [admitWorkspace, Bool.and_eq_true] at hAdmit
  have hSess := hAdmit.1.2
  simp only [checkSessionGrant, hSg, hWorker, Bool.not_true, Bool.false_and, Bool.and_eq_true,
    List.all_eq_true] at hSess
  obtain ⟨⟨⟨_, _⟩, hSec⟩, hEg⟩ := hSess
  constructor
  · cases hE : spec.workspace.egress with
    | none => rfl
    | unrestricted => simp [hE] at hEg
    | restricted _ => simp [hE] at hEg
  · cases hS : spec.workspace.secrets with
    | nil => rfl
    | cons hd tl =>
      have := hSec hd (by simp [hS])
      simp at this

/-- An active ephemeral `SessionGrant` strictly bounds mounts to `attachedVolumes`, secrets to
    `allowedSecrets`, and requires `nowEpochS < expiresAt`. -/
theorem admit_session_scopes_volumes_and_secrets
    (spec : SystemSpec) (sg : SessionGrant) (computedHash : String) (overrideSigValid : Bool)
    (hSg : spec.sessionGrant = some sg)
    (hAdmit : admitWorkspace spec computedHash overrideSigValid = true) :
    spec.nowEpochS < sg.expiresAt ∧
    (∀ m ∈ spec.workspace.mounts, m.volumeId ∈ sg.attachedVolumes) ∧
    (∀ s ∈ spec.workspace.secrets, s ∈ sg.allowedSecrets) := by
  simp only [admitWorkspace, Bool.and_eq_true] at hAdmit
  have hSess := hAdmit.1.2
  simp only [checkSessionGrant, hSg, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at hSess
  obtain ⟨⟨⟨hExp, hVols⟩, hSecs⟩, _⟩ := hSess
  refine ⟨hExp, ?_, ?_⟩
  · intro m hM
    exact List.mem_of_elem_eq_true (hVols m hM)
  · intro s hS
    exact List.mem_of_elem_eq_true (hSecs s hS).2

-- Planner Session Bidirectional Taint & StartAgentSession Anti-Exfiltration

structure VolumeTaintInfo where
  id : String
  sensitive : Bool
  untrusted : Bool
  deriving DecidableEq, Repr

structure PlannerTaintState where
  readSensitive : Bool := false
  readUntrusted : Bool := false
  sensitiveVolumesRead : List String := []
  deriving DecidableEq, Repr

def checkPlannerVolumeRead (st : PlannerTaintState) (vol : VolumeTaintInfo) : Bool :=
  if st.sensitiveVolumesRead.contains vol.id then
    true
  else if st.readSensitive && vol.untrusted then
    false
  else if st.readUntrusted && vol.sensitive then
    false
  else
    true

def checkPlannerWorkspaceTaint
    (st : PlannerTaintState) (egress : EgressClass)
    (readVols : List VolumeTaintInfo) (isDryRunCheck : Bool) : Bool :=
  if egress != .none && st.readSensitive then
    false
  else if !readVols.all (checkPlannerVolumeRead st) then
    false
  else if isDryRunCheck then
    true
  else
    let sensVols := readVols.filter (·.sensitive)
    let untrVols := readVols.filter (·.untrusted)
    let mixedDistinct := sensVols.any (fun sv => untrVols.any (fun uv => uv.id != sv.id))
    let sensWithEgress := egress != .none && !sensVols.isEmpty
    !(mixedDistinct || sensWithEgress)

def recordPlannerTaint
    (st : PlannerTaintState) (sensVols : List String) (untrusted : Bool) : PlannerTaintState :=
  let nextSens := if sensVols.isEmpty then st.readSensitive else true
  let nextVols := sensVols.foldl (fun acc v => if acc.contains v then acc else v :: acc) st.sensitiveVolumesRead
  { readSensitive := nextSens
    readUntrusted := st.readUntrusted || untrusted
    sensitiveVolumesRead := nextVols }

def checkAgentSessionStart (egress : EgressClass) (vols : List VolumeTaintInfo) : Bool :=
  if egress == .unrestricted then
    false
  else if egress == .none then
    true
  else
    let anyBoth := vols.any (fun v => v.sensitive && v.untrusted)
    let anySens := vols.any (·.sensitive)
    let anyUntr := vols.any (·.untrusted)
    !anyBoth && !(anySens && anyUntr)

private theorem foldl_dedup_preserves_mem (xs acc : List String) (v : String) (hv : v ∈ acc) :
    v ∈ xs.foldl (fun a x => if a.contains x then a else x :: a) acc := by
  induction xs generalizing acc with
  | nil => exact hv
  | cons hd tl ih =>
    simp only [List.foldl_cons]
    apply ih
    split
    · exact hv
    · exact List.mem_cons_of_mem _ hv

/-- Monotonicity of planner session taint: recording sensitive volumes or untrusted input never
    clears `readSensitive`, `readUntrusted`, or any previously read sensitive volume ID. -/
theorem planner_taint_monotone
    (st : PlannerTaintState) (sensVols : List String) (untrusted : Bool) :
    let st' := recordPlannerTaint st sensVols untrusted
    (st.readSensitive = true → st'.readSensitive = true) ∧
    (st.readUntrusted = true → st'.readUntrusted = true) ∧
    (∀ v ∈ st.sensitiveVolumesRead, v ∈ st'.sensitiveVolumesRead) := by
  refine ⟨?_, ?_, ?_⟩
  · intro h
    unfold recordPlannerTaint
    split <;> simp [h]
  · intro h
    simp [recordPlannerTaint, h]
  · intro v hv
    exact foldl_dedup_preserves_mem sensVols st.sensitiveVolumesRead v hv

/-- Bidirectional cross-domain bridge blocking: a planner session that has read sensitive data
    cannot request non-`none` egress or read any untrusted volume not already read; a session
    tainted by untrusted input cannot read any sensitive volume not already read. -/
theorem planner_taint_blocks_cross_domain_bridge
    (st : PlannerTaintState) (egress : EgressClass) (vol : VolumeTaintInfo)
    (readVols : List VolumeTaintInfo) (dry : Bool) :
    (st.readSensitive = true → egress ≠ .none →
      checkPlannerWorkspaceTaint st egress readVols dry = false) ∧
    (st.readSensitive = true → vol.untrusted = true → vol.id ∉ st.sensitiveVolumesRead →
      checkPlannerVolumeRead st vol = false) ∧
    (st.readUntrusted = true → vol.sensitive = true → vol.id ∉ st.sensitiveVolumesRead →
      checkPlannerVolumeRead st vol = false) := by
  refine ⟨?_, ?_, ?_⟩
  · intro hSens hEg
    have hBne : (egress != .none) = true := bne_iff_ne.mpr hEg
    simp [checkPlannerWorkspaceTaint, hSens, hBne]
  · intro hSens hUntr hNotIn
    simp [checkPlannerVolumeRead, hNotIn, hSens, hUntr]
  · intro hUntr hSens hNotIn
    simp [checkPlannerVolumeRead, hNotIn, hUntr, hSens]

/-- Online `StartAgentSession` anti-exfiltration soundness: if `checkAgentSessionStart` admits an
    online Planner Box (`egress ≠ .none`), egress is never `.unrestricted` and no pair of attached
    volumes (same or distinct) combines `sensitive = true` with `untrusted = true`. -/
theorem agent_session_start_blocks_sensitive_untrusted_online
    (egress : EgressClass) (vols : List VolumeTaintInfo)
    (hOk : checkAgentSessionStart egress vols = true)
    (hOnline : egress ≠ .none) :
    egress ≠ .unrestricted ∧
    (∀ v1 ∈ vols, ∀ v2 ∈ vols, ¬ (v1.sensitive = true ∧ v2.untrusted = true)) := by
  constructor
  · intro hUnres
    simp [checkAgentSessionStart, hUnres] at hOk
  · intro v1 hv1 v2 hv2 ⟨hSens, hUntr⟩
    have hNotUnres : (egress == .unrestricted) = false := by
      cases hE : egress <;> simp_all [checkAgentSessionStart]
    have hNotNone : (egress == .none) = false := beq_false_of_ne hOnline
    have hAnySens : vols.any (·.sensitive) = true := List.any_eq_true.mpr ⟨v1, hv1, hSens⟩
    have hAnyUntr : vols.any (·.untrusted) = true := List.any_eq_true.mpr ⟨v2, hv2, hUntr⟩
    simp [checkAgentSessionStart, hNotUnres, hNotNone, hAnySens, hAnyUntr] at hOk

end Alembic.Gatekeeper
