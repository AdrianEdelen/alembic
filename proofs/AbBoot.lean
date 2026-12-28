/-
  Alembic Stage 2 — Atomic A/B Generation Switcher & Crash-Safety Proofs (§4 Invariant #4).

  Mirrors `crates/ab-boot/src/lib.rs` 1-to-1 with zero external dependencies (`Init` only).
  Checked offline with `lean -DwarningAsError=true proofs/AbBoot.lean` (zero `sorry`).
-/

namespace Alembic.AbBoot

inductive Slot where
  | a
  | b
  deriving DecidableEq, Repr

def Slot.other : Slot → Slot
  | .a => .b
  | .b => .a

structure GenerationMeta where
  id : String
  imageSha256 : String
  version : Nat
  securityVersion : Nat := 0
  deriving DecidableEq, Repr

structure BootState where
  activeSlot : Slot
  genA : Option GenerationMeta := none
  genB : Option GenerationMeta := none
  pendingSlot : Option Slot := none
  remainingTries : Nat := 0
  lastRollbackFrom : Option Slot := none
  minSecurityVersion : Nat := 0
  deriving DecidableEq, Repr

inductive BootDecision where
  | confirmed (slot : Slot) (generation : GenerationMeta)
  | trial (slot : Slot) (generation : GenerationMeta)
  | rolledBack (slot : Slot) (generation : GenerationMeta) (failedSlot : Slot)
  deriving DecidableEq, Repr

def BootDecision.slot : BootDecision → Slot
  | .confirmed s _ => s
  | .trial s _ => s
  | .rolledBack s _ _ => s

def BootDecision.generation : BootDecision → GenerationMeta
  | .confirmed _ g => g
  | .trial _ g => g
  | .rolledBack _ g _ => g

def BootState.slotGen (s : BootState) : Slot → Option GenerationMeta
  | .a => s.genA
  | .b => s.genB

def BootState.setSlotGen (s : BootState) (slot : Slot) (g : Option GenerationMeta) : BootState :=
  match slot with
  | .a => { s with genA := g }
  | .b => { s with genB := g }

/-- A `BootState` is well-formed whenever the currently confirmed `activeSlot` holds a
    generation image, guaranteeing a valid fallback is always present on disk. -/
def WellFormed (s : BootState) : Prop :=
  ∃ g, s.slotGen s.activeSlot = some g

/-- Mirror of `BootState::stage_update`: writes strictly to the inactive slot (`activeSlot.other`),
    rejects zero tries, an already-pending update, or a security-version downgrade below
    `minSecurityVersion`, and never mutates `activeSlot`. -/
def stageUpdate (s : BootState) (newGen : GenerationMeta) (tries : Nat) : Option BootState :=
  if (s.slotGen s.activeSlot).isSome && tries > 0 && s.pendingSlot.isNone &&
      s.minSecurityVersion ≤ newGen.securityVersion then
    let target := s.activeSlot.other
    let updated := s.setSlotGen target (some newGen)
    some { updated with pendingSlot := some target, remainingTries := tries }
  else
    none

/-- Mirror of `BootState::select_boot_slot`: selects a pending trial generation if tries remain,
    automatically rolls back to `activeSlot` when tries are exhausted (e.g. after a crash before
    `confirmBoot`), or boots the confirmed `activeSlot` directly. -/
def selectBoot (s : BootState) : Option (BootState × BootDecision) :=
  match s.slotGen s.activeSlot with
  | none => none
  | some activeGen =>
    match s.pendingSlot with
    | some p =>
      if s.remainingTries > 0 && p != s.activeSlot then
        match s.slotGen p with
        | some pendingGen =>
          let next := { s with remainingTries := s.remainingTries - 1 }
          some (next, .trial p pendingGen)
        | none =>
          let next := { s with pendingSlot := none, remainingTries := 0, lastRollbackFrom := some p }
          some (next, .rolledBack s.activeSlot activeGen p)
      else
        let next := { s with pendingSlot := none, remainingTries := 0, lastRollbackFrom := some p }
        some (next, .rolledBack s.activeSlot activeGen p)
    | none =>
      some (s, .confirmed s.activeSlot activeGen)

/-- Mirror of `BootState::confirm_boot`: promotes `bootedSlot` to `activeSlot` only if it matches
    `pendingSlot` and holds a generation, clearing `pendingSlot` and `remainingTries` and advancing
    the monotonic `minSecurityVersion` floor. -/
def confirmBoot (s : BootState) (bootedSlot : Slot) : Option BootState :=
  if s.pendingSlot == some bootedSlot then
    match s.slotGen bootedSlot with
    | some bootedGen =>
      some { s with
        activeSlot := bootedSlot
        pendingSlot := none
        remainingTries := 0
        minSecurityVersion := max s.minSecurityVersion bootedGen.securityVersion }
    | none => none
  else
    none

/-- Mirror of `BootState::rollback_pending`: clears any pending trial update and rolls back to
    `activeSlot` without mutating `activeSlot` or `minSecurityVersion`. -/
def rollbackPending (s : BootState) : Option (BootState × BootDecision) :=
  match s.slotGen s.activeSlot with
  | none => none
  | some activeGen =>
    match s.pendingSlot with
    | none => some (s, .confirmed s.activeSlot activeGen)
    | some failedSlot =>
      let next := { s with pendingSlot := none, remainingTries := 0, lastRollbackFrom := some failedSlot }
      some (next, .rolledBack s.activeSlot activeGen failedSlot)

/-- Helper lemma: writing to the inactive slot (`s.activeSlot.other`) leaves the generation in
    `s.activeSlot` unchanged. -/
theorem slotGen_setSlotGen_other (s : BootState) (g : Option GenerationMeta) :
    (s.setSlotGen s.activeSlot.other g).slotGen s.activeSlot = s.slotGen s.activeSlot := by
  cases h : s.activeSlot <;> simp [BootState.setSlotGen, BootState.slotGen, Slot.other, h]

/-- Helper lemma: reading back the exact slot just written by `setSlotGen` returns the written
    value. -/
theorem slotGen_setSlotGen_self (s : BootState) (slot : Slot) (g : Option GenerationMeta) :
    (s.setSlotGen slot g).slotGen slot = g := by
  cases slot <;> simp [BootState.setSlotGen, BootState.slotGen]

/-- Helper lemma: `Slot.other` always returns a different slot from its input. -/
theorem slot_other_ne (slot : Slot) : slot.other ≠ slot := by
  cases slot <;> decide

/-- Staging safety (§4 Invariant #4): staging a candidate update into the inactive slot NEVER
    alters `activeSlot` and NEVER overwrites or clears the active slot's generation metadata. -/
theorem stage_preserves_active_slot
    (s s' : BootState) (newGen : GenerationMeta) (tries : Nat)
    (hStage : stageUpdate s newGen tries = some s') :
    s'.activeSlot = s.activeSlot ∧ s'.slotGen s.activeSlot = s.slotGen s.activeSlot := by
  unfold stageUpdate at hStage
  split at hStage
  · injection hStage with hEq
    subst hEq
    cases h : s.activeSlot <;>
      simp [BootState.setSlotGen, BootState.slotGen, Slot.other, h]
  · contradiction

/-- Crash-before-confirm rollback guarantee (§4 Invariant #4): starting from any confirmed state
    holding `origGen` in `s.activeSlot`, staging `newGen` with `tries = 1`, running `selectBoot`
    (which boots `newGen` as a trial in `s.activeSlot.other`), crashing or losing power BEFORE
    `confirmBoot`, and running `selectBoot` on the next boot deterministically rolls back to the
    exact original `activeSlot` and `origGen`, clearing `pendingSlot` and recording the failed
    slot. -/
theorem crash_before_confirm_rolls_back
    (s : BootState) (origGen newGen : GenerationMeta)
    (hActive : s.slotGen s.activeSlot = some origGen)
    (hNoPending : s.pendingSlot = none)
    (hSv : s.minSecurityVersion ≤ newGen.securityVersion) :
    ∃ sStaged sTrial sRollback,
      stageUpdate s newGen 1 = some sStaged ∧
      selectBoot sStaged = some (sTrial, .trial s.activeSlot.other newGen) ∧
      selectBoot sTrial = some (sRollback, .rolledBack s.activeSlot origGen s.activeSlot.other) ∧
      sRollback.activeSlot = s.activeSlot ∧
      sRollback.slotGen sRollback.activeSlot = some origGen ∧
      sRollback.pendingSlot = none ∧
      sRollback.lastRollbackFrom = some s.activeSlot.other := by
  let target := s.activeSlot.other
  let sStaged : BootState :=
    { s.setSlotGen target (some newGen) with pendingSlot := some target, remainingTries := 1 }
  let sTrial : BootState := { sStaged with remainingTries := 0 }
  let sRollback : BootState :=
    { sTrial with pendingSlot := none, remainingTries := 0, lastRollbackFrom := some target }
  refine ⟨sStaged, sTrial, sRollback, ?_, ?_, ?_, ?_, ?_, rfl, rfl⟩
  · cases hSlot : s.activeSlot <;>
      simp [sStaged, target, stageUpdate, BootState.slotGen, hSlot, hNoPending, hSv] at hActive ⊢ <;>
      simp [hActive]
  · cases hSlot : s.activeSlot <;>
      simp [sStaged, sTrial, target, selectBoot, BootState.setSlotGen, BootState.slotGen,
        Slot.other, hSlot] at hActive ⊢ <;>
      simp [hActive]
  · cases hSlot : s.activeSlot <;>
      simp [sStaged, sTrial, sRollback, target, selectBoot, BootState.setSlotGen, BootState.slotGen,
        Slot.other, hSlot] at hActive ⊢ <;>
      simp [hActive]
  · cases hSlot : s.activeSlot <;>
      simp [sStaged, sTrial, sRollback, target, BootState.setSlotGen, Slot.other, hSlot]
  · cases hSlot : s.activeSlot <;>
      simp [sStaged, sTrial, sRollback, target, BootState.setSlotGen, BootState.slotGen,
        Slot.other, hSlot] at hActive ⊢ <;>
      simp [hActive]

/-- Clean upgrade confirmation guarantee (§4 Invariant #4): starting from any confirmed state,
    staging `newGen` with `tries ≥ 1`, booting it as a trial via `selectBoot`, and confirming it
    with `confirmBoot` promotes `s.activeSlot.other` to `activeSlot` so the subsequent `selectBoot`
    stays cleanly on `.confirmed s.activeSlot.other newGen`. -/
theorem confirm_advances_cleanly
    (s : BootState) (origGen newGen : GenerationMeta) (tries : Nat)
    (hActive : s.slotGen s.activeSlot = some origGen)
    (hNoPending : s.pendingSlot = none)
    (hTries : tries > 0)
    (hSv : s.minSecurityVersion ≤ newGen.securityVersion) :
    ∃ sStaged sTrial sConfirmed,
      stageUpdate s newGen tries = some sStaged ∧
      selectBoot sStaged = some (sTrial, .trial s.activeSlot.other newGen) ∧
      confirmBoot sTrial s.activeSlot.other = some sConfirmed ∧
      selectBoot sConfirmed = some (sConfirmed, .confirmed s.activeSlot.other newGen) ∧
      sConfirmed.activeSlot = s.activeSlot.other ∧
      sConfirmed.pendingSlot = none := by
  let target := s.activeSlot.other
  let sStaged : BootState :=
    { s.setSlotGen target (some newGen) with pendingSlot := some target, remainingTries := tries }
  let sTrial : BootState := { sStaged with remainingTries := tries - 1 }
  let sConfirmed : BootState :=
    { sTrial with
      activeSlot := target
      pendingSlot := none
      remainingTries := 0
      minSecurityVersion := max s.minSecurityVersion newGen.securityVersion }
  refine ⟨sStaged, sTrial, sConfirmed, ?_, ?_, ?_, ?_, rfl, rfl⟩
  · cases hSlot : s.activeSlot <;>
      simp [sStaged, target, stageUpdate, BootState.slotGen, hSlot, hNoPending, hTries, hSv] at hActive ⊢ <;>
      simp [hActive]
  · cases hSlot : s.activeSlot <;>
      simp [sStaged, sTrial, target, selectBoot, BootState.setSlotGen, BootState.slotGen,
        Slot.other, hSlot, hTries] at hActive ⊢ <;>
      simp [hActive]
  · cases hSlot : s.activeSlot <;>
      simp [sStaged, sTrial, sConfirmed, target, confirmBoot, BootState.setSlotGen,
        BootState.slotGen, Slot.other, hSlot]
  · cases hSlot : s.activeSlot <;>
      simp [sStaged, sTrial, sConfirmed, target, selectBoot, BootState.setSlotGen,
        BootState.slotGen, Slot.other, hSlot]

/-- Always-bootable liveness & invariant preservation (§4 Invariant #4): whenever `activeSlot`
    contains a valid generation (`WellFormed s`), `selectBoot s` ALWAYS succeeds, selects a slot
    that holds the exact returned generation metadata, and leaves the resulting state `WellFormed`. -/
theorem always_bootable
    (s : BootState) (hWf : WellFormed s) :
    ∃ s' d,
      selectBoot s = some (s', d) ∧
      s'.slotGen d.slot = some d.generation ∧
      WellFormed s' := by
  obtain ⟨activeGen, hActive⟩ := hWf
  unfold selectBoot
  rw [hActive]
  cases hPend : s.pendingSlot with
  | none =>
    refine ⟨s, .confirmed s.activeSlot activeGen, rfl, ?_, ⟨activeGen, hActive⟩⟩
    simpa [BootDecision.slot, BootDecision.generation] using hActive
  | some p =>
    by_cases hCond : (s.remainingTries > 0 && (p != s.activeSlot)) = true
    · simp only [hCond, ↓reduceIte]
      cases hPgen : s.slotGen p with
      | some pendingGen =>
        refine ⟨{ s with remainingTries := s.remainingTries - 1 }, .trial p pendingGen, ?_, ?_, ?_⟩
        · simp [hPend]
        · cases p <;> simpa [BootDecision.slot, BootDecision.generation, BootState.slotGen] using hPgen
        · refine ⟨activeGen, ?_⟩
          cases hA : s.activeSlot <;> simpa [BootState.slotGen, hA] using hActive
      | none =>
        refine ⟨{ s with pendingSlot := none, remainingTries := 0, lastRollbackFrom := some p },
          .rolledBack s.activeSlot activeGen p, rfl, ?_, ?_⟩
        · cases hA : s.activeSlot <;>
            simpa [BootDecision.slot, BootDecision.generation, BootState.slotGen, hA] using hActive
        · refine ⟨activeGen, ?_⟩
          cases hA : s.activeSlot <;> simpa [BootState.slotGen, hA] using hActive
    · simp only [hCond, Bool.false_eq_true, ↓reduceIte]
      refine ⟨{ s with pendingSlot := none, remainingTries := 0, lastRollbackFrom := some p },
        .rolledBack s.activeSlot activeGen p, rfl, ?_, ?_⟩
      · cases hA : s.activeSlot <;>
          simpa [BootDecision.slot, BootDecision.generation, BootState.slotGen, hA] using hActive
      · refine ⟨activeGen, ?_⟩
        cases hA : s.activeSlot <;> simpa [BootState.slotGen, hA] using hActive

/-- Fail-closed double-staging guard: once a candidate update is pending in `pendingSlot`,
    attempting to stage another update is always rejected (`none`). -/
theorem double_stage_rejected
    (s : BootState) (p : Slot) (newGen : GenerationMeta) (tries : Nat)
    (hPend : s.pendingSlot = some p) :
    stageUpdate s newGen tries = none := by
  simp [stageUpdate, hPend]

/-- Fail-closed confirmation guard: calling `confirmBoot` with any slot other than `pendingSlot`
    is always rejected (`none`). -/
theorem confirm_wrong_slot_rejected
    (s : BootState) (booted : Slot)
    (hMismatch : s.pendingSlot ≠ some booted) :
    confirmBoot s booted = none := by
  unfold confirmBoot
  have hBeq : (s.pendingSlot == some booted) = false := beq_false_of_ne hMismatch
  simp [hBeq]

/-- Anti-downgrade guard: staging any generation with `securityVersion < s.minSecurityVersion`
    is always rejected (`none`). -/
theorem stageUpdate_rejects_downgrade
    (s : BootState) (newGen : GenerationMeta) (tries : Nat)
    (hDowngrade : newGen.securityVersion < s.minSecurityVersion) :
    stageUpdate s newGen tries = none := by
  unfold stageUpdate
  have hNotLe : ¬ (s.minSecurityVersion ≤ newGen.securityVersion) := Nat.not_le.mpr hDowngrade
  simp [hNotLe]

/-- Monotonic security-version floor on confirmation: `confirmBoot` never decreases
    `minSecurityVersion`. -/
theorem confirmBoot_monotonic_security_version
    (s s' : BootState) (slot : Slot)
    (hConfirm : confirmBoot s slot = some s') :
    s.minSecurityVersion ≤ s'.minSecurityVersion := by
  unfold confirmBoot at hConfirm
  split at hConfirm
  · cases hGen : s.slotGen slot with
    | none => simp [hGen] at hConfirm
    | some bootedGen =>
      simp only [hGen, Option.some.injEq] at hConfirm
      subst hConfirm
      exact Nat.le_max_left s.minSecurityVersion bootedGen.securityVersion
  · contradiction

/-- `selectBoot` never mutates `minSecurityVersion` (neither on confirmed, trial, nor rollback). -/
theorem selectBoot_preserves_min_security_version
    (s s' : BootState) (d : BootDecision)
    (hSelect : selectBoot s = some (s', d)) :
    s'.minSecurityVersion = s.minSecurityVersion := by
  unfold selectBoot at hSelect
  cases hActive : s.slotGen s.activeSlot with
  | none => simp [hActive] at hSelect
  | some _ =>
    simp only [hActive] at hSelect
    cases hPend : s.pendingSlot with
    | none =>
      simp only [hPend, Option.some.injEq, Prod.mk.injEq] at hSelect
      rw [← hSelect.1]
    | some p =>
      simp only [hPend] at hSelect
      split at hSelect
      · cases hPgen : s.slotGen p with
        | none =>
          simp only [hPgen, Option.some.injEq, Prod.mk.injEq] at hSelect
          rw [← hSelect.1]
        | some _ =>
          simp only [hPgen, Option.some.injEq, Prod.mk.injEq] at hSelect
          rw [← hSelect.1]
      · simp only [Option.some.injEq, Prod.mk.injEq] at hSelect
        rw [← hSelect.1]

/-- `stageUpdate` never mutates `minSecurityVersion` (the floor only advances on `confirmBoot`). -/
theorem stageUpdate_preserves_min_security_version
    (s s' : BootState) (newGen : GenerationMeta) (tries : Nat)
    (hStage : stageUpdate s newGen tries = some s') :
    s'.minSecurityVersion = s.minSecurityVersion := by
  unfold stageUpdate at hStage
  split at hStage
  · injection hStage with hEq
    subst hEq
    cases hSlot : s.activeSlot <;> simp [BootState.setSlotGen, Slot.other, hSlot]
  · contradiction

/-- `rollbackPending` preserves `WellFormed`, leaves `activeSlot` and `minSecurityVersion`
    unchanged, and clears `pendingSlot` and `remainingTries` whenever a trial was active. -/
theorem rollbackPending_preserves_invariants
    (s s' : BootState) (d : BootDecision)
    (hRb : rollbackPending s = some (s', d)) :
    WellFormed s' ∧
    s'.activeSlot = s.activeSlot ∧
    s'.minSecurityVersion = s.minSecurityVersion ∧
    s'.pendingSlot = none ∧
    s'.remainingTries = (match s.pendingSlot with | none => s.remainingTries | some _ => 0) := by
  unfold rollbackPending at hRb
  cases hActive : s.slotGen s.activeSlot with
  | none => simp [hActive] at hRb
  | some activeGen =>
    simp only [hActive] at hRb
    cases hPend : s.pendingSlot with
    | none =>
      simp only [hPend, Option.some.injEq, Prod.mk.injEq] at hRb
      rcases hRb with ⟨rfl, _⟩
      exact ⟨⟨activeGen, hActive⟩, rfl, rfl, hPend, rfl⟩
    | some failedSlot =>
      simp only [hPend, Option.some.injEq, Prod.mk.injEq] at hRb
      rcases hRb with ⟨rfl, _⟩
      refine ⟨⟨activeGen, ?_⟩, rfl, rfl, rfl, rfl⟩
      cases hA : s.activeSlot <;> simpa [BootState.slotGen, hA] using hActive

end Alembic.AbBoot
