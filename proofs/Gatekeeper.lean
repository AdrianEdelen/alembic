/-
  PureOS Layer 1 Gatekeeper — Formal Policy Model & Soundness Proofs (ADR-0001 / ADR-0002 / ADR-0003).

  Mirrors `crates/gatekeeper/` 1-to-1 with zero external dependencies (`Init` only).
  Checked offline with `lean -DwarningAsError=true` (zero `sorry`).
-/

namespace PureOS.Gatekeeper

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
  deriving DecidableEq, Repr

structure WorkspaceReq where
  id : String
  integrity : Integrity := .trusted
  egress : EgressClass := .none
  mounts : List MountSpec := []
  secrets : List String := []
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

def allNonEmptyAndUnique : List String → Bool
  | [] => true
  | x :: xs => !x.isEmpty && !xs.contains x && allNonEmptyAndUnique xs

def checkWellFormed (spec : SystemSpec) : Bool :=
  let actors := allActors spec
  let actorIds := actors.map (·.id)
  let volIds := spec.volumes.map (·.id)
  let secIds := spec.secrets.map (·.id)
  allNonEmptyAndUnique actorIds &&
  allNonEmptyAndUnique volIds &&
  allNonEmptyAndUnique secIds &&
  actors.all (fun a =>
    a.mounts.all (fun m => volIds.contains m.volumeId) &&
    a.secrets.all (fun s => secIds.contains s)) &&
  spec.activeLeases.all (fun l => volIds.contains l.volumeId) &&
  spec.pipes.all (fun p => actorIds.contains p.fromActor && actorIds.contains p.toActor)

-- ADR-0001 State Exclusivity checks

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

def writableMountsConflict (a b : MountSpec) : Bool :=
  a.intent.isWritable && b.intent.isWritable && a.volumeId == b.volumeId &&
  (a.intent == .exclusiveMaintenance || a.intent == .output ||
   b.intent == .exclusiveMaintenance || b.intent == .output ||
   a.branchId == b.branchId)

def noDuplicateWritableMounts : List MountSpec → Bool
  | [] => true
  | m :: ms => ms.all (fun m' => !writableMountsConflict m m') && noDuplicateWritableMounts ms

def checkExclusivity (spec : SystemSpec) : Bool :=
  let leasesOk := spec.activeLeases.all (fun l =>
    match findVolume spec l.volumeId with
    | some v => !(v.mode == .branchable && (l.kind == .permanent || l.kind == .maint))
    | none => false)
  let servicesOk := spec.services.all (fun svc =>
    svc.mounts.all (fun m =>
      match findVolume spec m.volumeId with
      | some v => mountMatchesMode m v && !(m.intent.isWritable && v.mode == .branchable)
      | none => false))
  let wsMountsOk := spec.workspace.mounts.all (fun m =>
    (match findVolume spec m.volumeId with
     | some v => mountMatchesMode m v
     | none => false) &&
    spec.activeLeases.all (fun l => mountNoLeaseConflict m l))
  leasesOk && servicesOk && wsMountsOk && noDuplicateWritableMounts spec.workspace.mounts

-- ADR-0002 Transitive Taint Closure & Anti-Exfiltration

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
    if l.kind == .permanent && l.holder == a.id then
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
    if l.kind == .permanent && l.volumeId == vid then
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
        (a.id, { untrusted := a.integrity == .untrusted || a.hasIngress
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
    (requiredEgress : EgressClass) : Bool :=
  match grant with
  | none => false
  | some g =>
    g.specHash == expectedHash &&
    decide (nowEpochS < g.expiresAt) &&
    !g.reason.isEmpty &&
    !g.principal.isEmpty &&
    g.targetEgress == requiredEgress

def actorAntiExfilOk
    (spec : SystemSpec)
    (computedHash : String)
    (st : TaintState)
    (a : Actor) : Bool :=
  let lbl := lookupLabel st.actors a.id
  if !(lbl.reachable && lbl.untrusted && lbl.sensitive) then
    true
  else
    let ingressOk :=
      !a.hasIngress || hasValidOverride spec.overrideGrant computedHash spec.nowEpochS .unrestricted
    let egressOk :=
      match a.egress with
      | .none => true
      | .unrestricted =>
        hasValidOverride spec.overrideGrant computedHash spec.nowEpochS .unrestricted
      | .restricted pid =>
        spec.allowedRestrictedTaintedPolicies.contains pid ||
        hasValidOverride spec.overrideGrant computedHash spec.nowEpochS (.restricted pid)
    ingressOk && egressOk

def checkAntiExfiltration (spec : SystemSpec) (computedHash : String) : Bool :=
  let st := runClosure spec
  (allActors spec).all (actorAntiExfilOk spec computedHash st)

def admitWorkspace (spec : SystemSpec) (computedHash : String) : Bool :=
  checkWellFormed spec && checkExclusivity spec && checkAntiExfiltration spec computedHash

-- Helper lemmas for clean proofs

/-- Looking up a volume by its ID in a list with unique IDs returns that exact volume. -/
private theorem findVolume_unique_match
    (vols : List VolumeSpec) (v : VolumeSpec)
    (hUniq : allNonEmptyAndUnique (vols.map (·.id)) = true)
    (hMem : v ∈ vols) :
    vols.find? (fun x => x.id == v.id) = some v := by
  induction vols with
  | nil => cases hMem
  | cons hd tl ih =>
    simp only [List.map_cons, allNonEmptyAndUnique, Bool.and_eq_true, Bool.not_eq_true'] at hUniq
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

/-- Anti-exfiltration soundness (ADR-0002): whenever the Gatekeeper admits a workspace,
    no actor reachable in the transitive taint closure can be untrusted and sensitive with
    unrestricted egress (or external ingress) unless a valid, unexpired override matches spec_hash. -/
theorem admit_forbids_exfiltration
    (spec : SystemSpec) (computedHash : String) (a : Actor)
    (hAdmit : admitWorkspace spec computedHash = true)
    (hActor : a ∈ allActors spec) :
    let st := runClosure spec
    let lbl := lookupLabel st.actors a.id
    ¬ (lbl.reachable = true ∧
       lbl.untrusted = true ∧
       lbl.sensitive = true ∧
       (a.egress = .unrestricted ∨ a.hasIngress = true) ∧
       hasValidOverride spec.overrideGrant computedHash spec.nowEpochS .unrestricted = false) := by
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

/-- Conservative restricted egress soundness (ADR-0002): whenever the Gatekeeper admits a workspace,
    a reachable untrusted and sensitive actor with restricted(policy_id) egress is allowed only if
    policy_id is explicitly opted into or authorized by a valid, unexpired human override. -/
theorem admit_forbids_restricted_tainted_without_optin
    (spec : SystemSpec) (computedHash : String) (a : Actor) (pid : String)
    (hAdmit : admitWorkspace spec computedHash = true)
    (hActor : a ∈ allActors spec)
    (hEgress : a.egress = .restricted pid) :
    let st := runClosure spec
    let lbl := lookupLabel st.actors a.id
    (lbl.reachable = true ∧ lbl.untrusted = true ∧ lbl.sensitive = true) →
      (pid ∈ spec.allowedRestrictedTaintedPolicies ∨
       hasValidOverride spec.overrideGrant computedHash spec.nowEpochS (.restricted pid) = true) := by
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

/-- State exclusivity soundness (ADR-0001): whenever the Gatekeeper admits a workspace,
    every mount obeys its volume mode (no branch_commit on exclusive, no exclusive_maintenance
    on branchable), no exclusive writer collides with an active lease, no branch_commit collides
    with a permanent/maint/same-branch lease, and no two writable mounts collide. -/
theorem admit_enforces_exclusivity
    (spec : SystemSpec) (computedHash : String)
    (hAdmit : admitWorkspace spec computedHash = true) :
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
    noDuplicateWritableMounts spec.workspace.mounts = true := by
  simp only [admitWorkspace, Bool.and_eq_true] at hAdmit
  obtain ⟨⟨hWf, hExcl⟩, _⟩ := hAdmit
  simp only [checkWellFormed, Bool.and_eq_true] at hWf
  have hVolUniq : allNonEmptyAndUnique (spec.volumes.map (·.id)) = true := hWf.1.1.1.1.2
  simp only [checkExclusivity, Bool.and_eq_true] at hExcl
  obtain ⟨⟨⟨_, _⟩, hWsMounts⟩, hNoDup⟩ := hExcl
  simp only [List.all_eq_true] at hWsMounts
  refine ⟨?_, ?_, ?_, hNoDup⟩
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

/-- Anti-vacuity (completeness): the Gatekeeper does not vacuously reject everything — any
    compliant isolated workspace with egress=none mounting a declared volume read-only is admitted. -/
theorem admit_allows_compliant
    (wsId volId : String)
    (mode : VolumeMode) (sens : Sensitivity) (volInteg wsInteg : Integrity)
    (hWs : wsId.isEmpty = false)
    (hVol : volId.isEmpty = false)
    (computedHash : String) :
    admitWorkspace
      { volumes := [{ id := volId, mode := mode, sensitivity := sens, integrity := volInteg }]
        workspace :=
          { id := wsId
            integrity := wsInteg
            egress := .none
            mounts := [{ volumeId := volId, intent := .ro }] } }
      computedHash = true := by
  simp [admitWorkspace, checkWellFormed, checkExclusivity, checkAntiExfiltration,
    allActors, allNonEmptyAndUnique, findVolume, mountMatchesMode, noDuplicateWritableMounts,
    actorAntiExfilOk, hWs, hVol]

end PureOS.Gatekeeper
