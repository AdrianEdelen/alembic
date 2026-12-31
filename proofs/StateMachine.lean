/-
  Alembic Layer 1 CoW State Manager — Formal Model & Exclusivity/Crash-Safety Proofs.

  Mirrors `crates/state-btrfs/src/lib.rs` 1-to-1 with zero external dependencies (`Init` only).
  Checked offline with `lean -DwarningAsError=true proofs/StateMachine.lean` (zero `sorry`).
-/

import Ids

open Alembic.Ids

namespace Alembic.StateMachine

inductive VolumeMode where
  | exclusive
  | branchable
  deriving DecidableEq, Repr

inductive Lease where
  | none
  | permanent (holder : String)
  | maint (branchId : String)
  deriving DecidableEq, Repr

inductive BranchIntent where
  | discard
  | commit
  | maint
  deriving DecidableEq, Repr

structure Volume where
  name : String
  mode : VolumeMode
  head : String
  lease : Lease
  deriving DecidableEq, Repr

structure Snapshot where
  id : String
  volume : String
  parent : Option String
  retainedConflict : Bool
  tainted : Bool := false
  deriving DecidableEq, Repr

structure Branch where
  id : String
  volume : String
  base : String
  intent : BranchIntent
  frozen : Bool
  sealedSnap : Option String
  attachedPid : Option Nat := none
  tainted : Bool := false
  ownerSession : Option String := none
  deriving DecidableEq, Repr

structure Catalog where
  volumes : List Volume := []
  snapshots : List Snapshot := []
  branches : List Branch := []
  deriving DecidableEq, Repr

def Catalog.empty : Catalog := {}

inductive Step where
  | initVolume (name : String) (mode : VolumeMode)
  | acquirePermanent (vol : String) (actor : String)
  | releasePermanent (vol : String) (actor : String)
  | branchRw (vol : String) (baseSnap : String) (branchId : String) (intent : BranchIntent)
      (ownerSession : Option String := none)
  | sealRo (branchId : String) (newSnapId : String)
  | casHead (vol : String) (expectedBase : String) (newSnap : String)
  | discardBranch (branchId : String)
  | attachBranch (branchId : String) (pid : Nat)
  | detachBranch (branchId : String)
  | setBranchTainted (branchId : String) (tainted : Bool)
  | rewindVolume (vol : String) (snapshotId : String)
  | deleteSnapshot (snapId : String)
  | cleanupUncommitted
  deriving DecidableEq, Repr

inductive StepOutcome where
  | ok
  | errInvalidId
  | errAlreadyExists
  | errNotFound
  | errPolicyViolation
  | errLeaseConflict
  | errBranchInUse
  | errCasConflict
  deriving DecidableEq, Repr

-- Identifier validation re-exported from `Alembic.Ids` (mirrors `alembic_gatekeeper::validate_id`).

-- Catalog lookup & update primitives

def findVolume (cat : Catalog) (name : String) : Option Volume :=
  cat.volumes.find? (fun v => v.name == name)

def findSnapshot (cat : Catalog) (id : String) : Option Snapshot :=
  cat.snapshots.find? (fun s => s.id == id)

def findBranch (cat : Catalog) (id : String) : Option Branch :=
  cat.branches.find? (fun b => b.id == id)

def findBranchBySealedSnap (cat : Catalog) (snapId : String) : Option Branch :=
  cat.branches.find? (fun b => b.sealedSnap == some snapId)

def isHead (cat : Catalog) (snapId : String) : Bool :=
  cat.volumes.any (fun v => v.head == snapId)

def updateVolume (vols : List Volume) (name : String) (f : Volume → Volume) : List Volume :=
  vols.map (fun v => if v.name == name then f v else v)

def updateSnapshot (snaps : List Snapshot) (id : String) (f : Snapshot → Snapshot) : List Snapshot :=
  snaps.map (fun s => if s.id == id then f s else s)

def updateBranch (bs : List Branch) (id : String) (f : Branch → Branch) : List Branch :=
  bs.map (fun b => if b.id == id then f b else b)

def removeBranch (bs : List Branch) (id : String) : List Branch :=
  bs.filter (fun b => b.id != id)

def removeSnapshot (snaps : List Snapshot) (id : String) : List Snapshot :=
  snaps.filter (fun s => s.id != id)

-- Transition functions mirroring `StateManager` in `crates/state-btrfs/src/lib.rs`.

def stepInitVolume (cat : Catalog) (name : String) (mode : VolumeMode) : StepOutcome × Catalog :=
  if !isValidId name then
    (.errInvalidId, cat)
  else if (findVolume cat name).isSome then
    (.errAlreadyExists, cat)
  else
    let initSnap := name ++ "-s0"
    if (findSnapshot cat initSnap).isSome then
      (.errAlreadyExists, cat)
    else
      let vol : Volume := { name := name, mode := mode, head := initSnap, lease := .none }
      let snap : Snapshot :=
        { id := initSnap, volume := name, parent := none, retainedConflict := false }
      (.ok, { cat with volumes := vol :: cat.volumes, snapshots := snap :: cat.snapshots })

def stepAcquirePermanent (cat : Catalog) (vol actor : String) : StepOutcome × Catalog :=
  if !isValidId vol || !isValidId actor then
    (.errInvalidId, cat)
  else
    match findVolume cat vol with
    | none => (.errNotFound, cat)
    | some v =>
      if v.mode != .exclusive then
        (.errPolicyViolation, cat)
      else if v.lease != .none then
        (.errLeaseConflict, cat)
      else
        (.ok, { cat with volumes := updateVolume cat.volumes vol (fun x => { x with lease := .permanent actor }) })

def stepReleasePermanent (cat : Catalog) (vol actor : String) : StepOutcome × Catalog :=
  if !isValidId vol || !isValidId actor then
    (.errInvalidId, cat)
  else
    match findVolume cat vol with
    | none => (.errNotFound, cat)
    | some v =>
      if v.lease != .permanent actor then
        (.errLeaseConflict, cat)
      else
        (.ok, { cat with volumes := updateVolume cat.volumes vol (fun x => { x with lease := .none }) })

def optIdValid : Option String → Bool
  | none => true
  | some s => isValidId s

def stepBranchRw
    (cat : Catalog) (vol baseSnap branchId : String) (intent : BranchIntent)
    (ownerSession : Option String := none) : StepOutcome × Catalog :=
  if !isValidId vol || !isValidId baseSnap || !isValidId branchId || !optIdValid ownerSession then
    (.errInvalidId, cat)
  else
    match findVolume cat vol with
    | none => (.errNotFound, cat)
    | some v =>
      if (findBranch cat branchId).isSome then
        (.errAlreadyExists, cat)
      else
        match findSnapshot cat baseSnap with
        | none => (.errNotFound, cat)
        | some snap =>
          if snap.volume != vol then
            (.errPolicyViolation, cat)
          else
            match v.mode, intent with
            | .exclusive, .commit => (.errPolicyViolation, cat)
            | .branchable, .maint => (.errPolicyViolation, cat)
            | .branchable, .commit =>
              if v.lease != .none then
                (.errLeaseConflict, cat)
              else
                let br : Branch :=
                  { id := branchId, volume := vol, base := baseSnap,
                    intent := intent, frozen := false, sealedSnap := none,
                    ownerSession := ownerSession }
                (.ok, { cat with branches := br :: cat.branches })
            | .exclusive, .maint =>
              if v.lease != .none then
                (.errLeaseConflict, cat)
              else if v.head != baseSnap then
                (.errPolicyViolation, cat)
              else
                let br : Branch :=
                  { id := branchId, volume := vol, base := baseSnap,
                    intent := .maint, frozen := false, sealedSnap := none,
                    ownerSession := ownerSession }
                let vols' := updateVolume cat.volumes vol (fun x => { x with lease := .maint branchId })
                (.ok, { cat with volumes := vols', branches := br :: cat.branches })
            | _, .discard =>
              let br : Branch :=
                { id := branchId, volume := vol, base := baseSnap,
                  intent := .discard, frozen := false, sealedSnap := none,
                  ownerSession := ownerSession }
              (.ok, { cat with branches := br :: cat.branches })

def stepSealRo (cat : Catalog) (branchId newSnapId : String) : StepOutcome × Catalog :=
  if !isValidId branchId || !isValidId newSnapId then
    (.errInvalidId, cat)
  else
    match findBranch cat branchId with
    | none => (.errNotFound, cat)
    | some b =>
      if b.attachedPid.isSome then
        (.errBranchInUse, cat)
      else if b.frozen then
        (.errPolicyViolation, cat)
      else if (findSnapshot cat newSnapId).isSome then
        (.errAlreadyExists, cat)
      else
        let branches' := updateBranch cat.branches branchId (fun x =>
          { x with frozen := true, sealedSnap := some newSnapId })
        let snap : Snapshot :=
          { id := newSnapId, volume := b.volume, parent := some b.base,
            retainedConflict := false, tainted := b.tainted }
        (.ok, { cat with branches := branches', snapshots := snap :: cat.snapshots })

def validateCasCommit (v : Volume) (expectedBase : String) (owning : Option Branch) : StepOutcome :=
  match owning with
  | some b =>
    if b.volume != v.name || !b.frozen then
      .errPolicyViolation
    else if b.base != expectedBase then
      .errPolicyViolation
    else
      match v.mode, b.intent with
      | _, .discard => .errPolicyViolation
      | .exclusive, .maint =>
        if v.lease != .maint b.id then .errLeaseConflict else .ok
      | .branchable, .commit =>
        if v.lease != .none then .errLeaseConflict else .ok
      | _, _ => .errPolicyViolation
  | none =>
    if v.mode == .exclusive then .errPolicyViolation else .ok

def stepCasHead (cat : Catalog) (vol expectedBase newSnap : String) : StepOutcome × Catalog :=
  if !isValidId vol || !isValidId expectedBase || !isValidId newSnap then
    (.errInvalidId, cat)
  else
    match findVolume cat vol with
    | none => (.errNotFound, cat)
    | some v =>
      match findSnapshot cat newSnap with
      | none => (.errNotFound, cat)
      | some snap =>
        if snap.volume != vol then
          (.errPolicyViolation, cat)
        else
          let owning := findBranchBySealedSnap cat newSnap
          match validateCasCommit v expectedBase owning with
          | .ok =>
            if v.head != expectedBase then
              let ownTainted := match owning with | some b => b.tainted | none => false
              let snaps' := updateSnapshot cat.snapshots newSnap (fun s =>
                { s with retainedConflict := true, tainted := s.tainted || ownTainted })
              let branches' := match owning with
                | some b => removeBranch cat.branches b.id
                | none => cat.branches
              (.errCasConflict, { cat with snapshots := snaps', branches := branches' })
            else
              let ownTainted := match owning with | some b => b.tainted | none => false
              let snaps' := updateSnapshot cat.snapshots newSnap (fun s =>
                { s with tainted := s.tainted || ownTainted })
              let vols' := updateVolume cat.volumes vol (fun x =>
                let nextLease := match owning with
                  | some b => if x.lease == .maint b.id then .none else x.lease
                  | none => x.lease
                { x with head := newSnap, lease := nextLease })
              let branches' := match owning with
                | some b => removeBranch cat.branches b.id
                | none => cat.branches
              (.ok, { volumes := vols', snapshots := snaps', branches := branches' })
          | err => (err, cat)

def stepDiscardBranch (cat : Catalog) (branchId : String) : StepOutcome × Catalog :=
  if !isValidId branchId then
    (.errInvalidId, cat)
  else
    match findBranch cat branchId with
    | none => (.errNotFound, cat)
    | some b =>
      if b.attachedPid.isSome then
        (.errBranchInUse, cat)
      else
        let branches' := removeBranch cat.branches branchId
        let snaps' := match b.sealedSnap with
          | some sid => if !isHead cat sid then removeSnapshot cat.snapshots sid else cat.snapshots
          | none => cat.snapshots
        let vols' := updateVolume cat.volumes b.volume (fun x =>
          if x.lease == .maint branchId then { x with lease := .none } else x)
        (.ok, { volumes := vols', snapshots := snaps', branches := branches' })

def stepAttachBranch (cat : Catalog) (branchId : String) (pid : Nat) : StepOutcome × Catalog :=
  if !isValidId branchId then
    (.errInvalidId, cat)
  else if pid == 0 then
    (.errPolicyViolation, cat)
  else
    match findBranch cat branchId with
    | none => (.errNotFound, cat)
    | some b =>
      if b.frozen then
        (.errPolicyViolation, cat)
      else if b.attachedPid.isSome then
        (.errBranchInUse, cat)
      else
        (.ok, { cat with branches := updateBranch cat.branches branchId (fun x => { x with attachedPid := some pid }) })

def stepDetachBranch (cat : Catalog) (branchId : String) : StepOutcome × Catalog :=
  if !isValidId branchId then
    (.errInvalidId, cat)
  else
    match findBranch cat branchId with
    | none => (.errNotFound, cat)
    | some _ =>
      (.ok, { cat with branches := updateBranch cat.branches branchId (fun x => { x with attachedPid := none }) })

def stepSetBranchTainted (cat : Catalog) (branchId : String) (tainted : Bool) : StepOutcome × Catalog :=
  if !isValidId branchId then
    (.errInvalidId, cat)
  else
    match findBranch cat branchId with
    | none => (.errNotFound, cat)
    | some _ =>
      (.ok, { cat with branches := updateBranch cat.branches branchId (fun x => { x with tainted := tainted }) })

def stepRewindVolume (cat : Catalog) (vol snapshotId : String) : StepOutcome × Catalog :=
  if !isValidId vol || !isValidId snapshotId then
    (.errInvalidId, cat)
  else
    match findVolume cat vol with
    | none => (.errNotFound, cat)
    | some v =>
      if v.lease != .none then
        (.errLeaseConflict, cat)
      else
        match findSnapshot cat snapshotId with
        | none => (.errNotFound, cat)
        | some s =>
          if s.volume != vol then
            (.errPolicyViolation, cat)
          else
            (.ok, { cat with volumes := updateVolume cat.volumes vol (fun x => { x with head := snapshotId }) })

def cleanupSnapOne (cat : Catalog) (acc : List Snapshot) (b : Branch) : List Snapshot :=
  match b.sealedSnap with
  | none => acc
  | some sid =>
    let retained := match acc.find? (fun s => s.id == sid) with
      | some s => s.retainedConflict
      | none => false
    if !isHead cat sid && !retained then removeSnapshot acc sid else acc

def cleanupSnaps (cat : Catalog) (bs : List Branch) (snaps : List Snapshot) : List Snapshot :=
  bs.foldl (cleanupSnapOne cat) snaps

def stepCleanupUncommitted (cat : Catalog) : StepOutcome × Catalog :=
  let snaps' := cleanupSnaps cat cat.branches cat.snapshots
  let vols' := cat.volumes.map (fun v => { v with lease := .none })
  (.ok, { volumes := vols', snapshots := snaps', branches := [] })

def stepDeleteSnapshot (cat : Catalog) (snapId : String) : StepOutcome × Catalog :=
  if !isValidId snapId then
    (.errInvalidId, cat)
  else if (findSnapshot cat snapId).isNone then
    (.ok, cat)
  else if cat.volumes.any (fun v => v.head == snapId) ||
          cat.branches.any (fun b => b.base == snapId || b.sealedSnap == some snapId) ||
          cat.snapshots.any (fun s => s.parent == some snapId) then
    (.errPolicyViolation, cat)
  else
    (.ok, { cat with snapshots := removeSnapshot cat.snapshots snapId })

def step (cat : Catalog) : Step → StepOutcome × Catalog
  | .initVolume name mode => stepInitVolume cat name mode
  | .acquirePermanent vol actor => stepAcquirePermanent cat vol actor
  | .releasePermanent vol actor => stepReleasePermanent cat vol actor
  | .branchRw vol baseSnap branchId intent ownerSession =>
    stepBranchRw cat vol baseSnap branchId intent ownerSession
  | .sealRo branchId newSnapId => stepSealRo cat branchId newSnapId
  | .casHead vol expectedBase newSnap => stepCasHead cat vol expectedBase newSnap
  | .discardBranch branchId => stepDiscardBranch cat branchId
  | .attachBranch branchId pid => stepAttachBranch cat branchId pid
  | .detachBranch branchId => stepDetachBranch cat branchId
  | .setBranchTainted branchId tainted => stepSetBranchTainted cat branchId tainted
  | .rewindVolume vol snapshotId => stepRewindVolume cat vol snapshotId
  | .deleteSnapshot snapId => stepDeleteSnapshot cat snapId
  | .cleanupUncommitted => stepCleanupUncommitted cat

def runTrace (cat : Catalog) : List Step → List StepOutcome × Catalog
  | [] => ([], cat)
  | s :: rest =>
    let (out, cat') := step cat s
    let (outs, finalCat) := runTrace cat' rest
    (out :: outs, finalCat)

-- Formal Invariant Definition

/-- A list of string keys has no duplicates. -/
def UniqueKeys : List String → Prop
  | [] => True
  | x :: xs => x ∉ xs ∧ UniqueKeys xs

/-- State Manager exclusivity and catalog consistency invariant:
    unique keys, no leases on branchable volumes, 1-to-1 correspondence between exclusive `maint`
    leases and live `maint` branches (preventing concurrent writers), mode-compatible branch
    intents, and every volume `head` pointing to an existing snapshot on that volume. -/
structure ExclusivityInvariant (cat : Catalog) : Prop where
  volUnique : UniqueKeys (cat.volumes.map (·.name))
  snapUnique : UniqueKeys (cat.snapshots.map (·.id))
  branchUnique : UniqueKeys (cat.branches.map (·.id))
  branchableNoLease :
    ∀ v ∈ cat.volumes, v.mode = .branchable → v.lease = .none
  maintLeaseHasBranch :
    ∀ v ∈ cat.volumes, ∀ bid,
      v.lease = .maint bid →
        v.mode = .exclusive ∧
        ∃ b ∈ cat.branches, b.id = bid ∧ b.volume = v.name ∧ b.intent = .maint ∧ b.base = v.head
  branchValid :
    ∀ b ∈ cat.branches,
      ∃ v ∈ cat.volumes, v.name = b.volume ∧
        (b.intent = .commit → v.mode = .branchable) ∧
        (b.intent = .maint → v.mode = .exclusive ∧ v.lease = .maint b.id ∧ b.base = v.head)
  headExists :
    ∀ v ∈ cat.volumes, ∃ s ∈ cat.snapshots, s.id = v.head ∧ s.volume = v.name

-- Helper lemmas for list lookup, uniqueness, map, and filter

private theorem uniqueKeys_unique_elem {α : Type} (key : α → String) (xs : List α)
    (hU : UniqueKeys (xs.map key)) {a b : α} (ha : a ∈ xs) (hb : b ∈ xs)
    (hk : key a = key b) : a = b := by
  induction xs with
  | nil => cases ha
  | cons hd tl ih =>
    simp only [List.map_cons, UniqueKeys] at hU
    simp only [List.mem_cons] at ha hb
    rcases ha with rfl | ha' <;> rcases hb with rfl | hb'
    · rfl
    · exfalso; exact hU.1 (hk ▸ List.mem_map_of_mem hb')
    · exfalso; exact hU.1 (hk.symm ▸ List.mem_map_of_mem ha')
    · exact ih hU.2 ha' hb'

private theorem find_none_not_mem_map {α : Type} (key : α → String) (xs : List α) (k : String)
    (hNone : xs.find? (fun x => key x == k) = none) :
    k ∉ xs.map key := by
  intro hMem
  rcases List.mem_map.mp hMem with ⟨x, hx, hkx⟩
  have hFalse := List.find?_eq_none.mp hNone x hx
  simp [hkx] at hFalse

private theorem find_some_mem_and_key {α : Type} (key : α → String) (xs : List α) (k : String) (x : α)
    (hSome : xs.find? (fun y => key y == k) = some x) :
    x ∈ xs ∧ key x = k := by
  have hMem := List.mem_of_find?_eq_some hSome
  have hPred := List.find?_some hSome
  exact ⟨hMem, beq_iff_eq.mp hPred⟩

private theorem uniqueKeys_filter {α : Type} (key : α → String) (p : α → Bool) (xs : List α)
    (hU : UniqueKeys (xs.map key)) :
    UniqueKeys ((xs.filter p).map key) := by
  induction xs with
  | nil => simp [UniqueKeys]
  | cons hd tl ih =>
    simp only [List.map_cons, UniqueKeys] at hU
    simp only [List.filter_cons]
    cases p hd
    · exact ih hU.2
    · refine ⟨?_, ih hU.2⟩
      intro hMem
      rcases List.mem_map.mp hMem with ⟨y, hy, hky⟩
      have hy' := (List.mem_filter.mp hy).1
      exact hU.1 (hky ▸ List.mem_map_of_mem hy')

private theorem map_names_updateVolume (vols : List Volume) (name : String) (f : Volume → Volume)
    (hName : ∀ v, (f v).name = v.name) :
    (updateVolume vols name f).map (·.name) = vols.map (·.name) := by
  unfold updateVolume
  rw [List.map_map]
  apply List.map_congr_left
  intro v _
  dsimp only [Function.comp]
  split
  · exact hName v
  · rfl

private theorem map_ids_updateSnapshot (snaps : List Snapshot) (id : String) (f : Snapshot → Snapshot)
    (hId : ∀ s, (f s).id = s.id) :
    (updateSnapshot snaps id f).map (·.id) = snaps.map (·.id) := by
  unfold updateSnapshot
  rw [List.map_map]
  apply List.map_congr_left
  intro s _
  dsimp only [Function.comp]
  split
  · exact hId s
  · rfl

private theorem map_ids_updateBranch (bs : List Branch) (id : String) (f : Branch → Branch)
    (hId : ∀ b, (f b).id = b.id) :
    (updateBranch bs id f).map (·.id) = bs.map (·.id) := by
  unfold updateBranch
  rw [List.map_map]
  apply List.map_congr_left
  intro b _
  dsimp only [Function.comp]
  split
  · exact hId b
  · rfl

private theorem mem_updateVolume_iff (vols : List Volume) (name : String) (f : Volume → Volume) (w : Volume) :
    w ∈ updateVolume vols name f ↔
      ∃ v ∈ vols, w = if v.name == name then f v else v := by
  simp only [updateVolume, List.mem_map]
  constructor
  · rintro ⟨v, hv, rfl⟩; exact ⟨v, hv, rfl⟩
  · rintro ⟨v, hv, rfl⟩; exact ⟨v, hv, rfl⟩

private theorem mem_updateSnapshot_iff (snaps : List Snapshot) (id : String) (f : Snapshot → Snapshot) (w : Snapshot) :
    w ∈ updateSnapshot snaps id f ↔
      ∃ s ∈ snaps, w = if s.id == id then f s else s := by
  simp only [updateSnapshot, List.mem_map]
  constructor
  · rintro ⟨s, hs, rfl⟩; exact ⟨s, hs, rfl⟩
  · rintro ⟨s, hs, rfl⟩; exact ⟨s, hs, rfl⟩

private theorem mem_updateBranch_iff (bs : List Branch) (id : String) (f : Branch → Branch) (w : Branch) :
    w ∈ updateBranch bs id f ↔
      ∃ b ∈ bs, w = if b.id == id then f b else b := by
  simp only [updateBranch, List.mem_map]
  constructor
  · rintro ⟨b, hb, rfl⟩; exact ⟨b, hb, rfl⟩
  · rintro ⟨b, hb, rfl⟩; exact ⟨b, hb, rfl⟩

private theorem isHead_false_ne (cat : Catalog) (sid : String)
    (hNotHead : isHead cat sid = false) (v : Volume) (hv : v ∈ cat.volumes) :
    v.head ≠ sid := by
  intro hEq
  have hAny : isHead cat sid = true := by
    unfold isHead
    exact List.any_eq_true.mpr ⟨v, hv, beq_iff_eq.mpr hEq⟩
  rw [hNotHead] at hAny
  cases hAny

private theorem cleanupSnapOne_unique (cat : Catalog) (snaps : List Snapshot) (b : Branch)
    (hU : UniqueKeys (snaps.map Snapshot.id)) :
    UniqueKeys ((cleanupSnapOne cat snaps b).map Snapshot.id) := by
  unfold cleanupSnapOne
  cases b.sealedSnap with
  | none => exact hU
  | some sid =>
    dsimp only
    by_cases hCond : (!isHead cat sid &&
      !(match snaps.find? (fun s => s.id == sid) with | some s => s.retainedConflict | none => false)) = true
    · simp only [hCond, ↓reduceIte]
      exact uniqueKeys_filter Snapshot.id (fun s => s.id != sid) snaps hU
    · simp only [hCond]
      exact hU

private theorem cleanupSnaps_unique (cat : Catalog) (bs : List Branch) (snaps : List Snapshot)
    (hU : UniqueKeys (snaps.map Snapshot.id)) :
    UniqueKeys ((cleanupSnaps cat bs snaps).map Snapshot.id) := by
  unfold cleanupSnaps
  induction bs generalizing snaps with
  | nil => exact hU
  | cons b tl ih =>
    simp only [List.foldl_cons]
    exact ih _ (cleanupSnapOne_unique cat snaps b hU)

private theorem cleanupSnapOne_preserves_head (cat : Catalog) (snaps : List Snapshot) (b : Branch)
    (s : Snapshot) (hs : s ∈ snaps) (hIsHead : isHead cat s.id = true) :
    s ∈ cleanupSnapOne cat snaps b := by
  unfold cleanupSnapOne
  cases b.sealedSnap with
  | none => exact hs
  | some sid =>
    dsimp only
    by_cases hCond : (!isHead cat sid &&
      !(match snaps.find? (fun x => x.id == sid) with | some x => x.retainedConflict | none => false)) = true
    · simp only [hCond, ↓reduceIte]
      simp only [Bool.and_eq_true, Bool.not_eq_true'] at hCond
      apply List.mem_filter.mpr
      refine ⟨hs, ?_⟩
      by_cases hEq : s.id = sid
      · rw [hEq, hCond.1] at hIsHead
        cases hIsHead
      · exact bne_iff_ne.mpr hEq
    · simp only [hCond]
      exact hs

private theorem cleanupSnaps_preserves_head (cat : Catalog) (bs : List Branch) (snaps : List Snapshot)
    (s : Snapshot) (hs : s ∈ snaps) (hIsHead : isHead cat s.id = true) :
    s ∈ cleanupSnaps cat bs snaps := by
  unfold cleanupSnaps
  induction bs generalizing snaps with
  | nil => exact hs
  | cons b tl ih =>
    simp only [List.foldl_cons]
    exact ih _ (cleanupSnapOne_preserves_head cat snaps b s hs hIsHead)

private theorem cleanupSnapOne_preserves_retained (cat : Catalog) (snaps : List Snapshot) (b : Branch)
    (hU : UniqueKeys (snaps.map Snapshot.id))
    (s : Snapshot) (hs : s ∈ snaps) (hRet : s.retainedConflict = true) :
    s ∈ cleanupSnapOne cat snaps b := by
  unfold cleanupSnapOne
  cases b.sealedSnap with
  | none => exact hs
  | some sid =>
    dsimp only
    by_cases hCond : (!isHead cat sid &&
      !(match snaps.find? (fun x => x.id == sid) with | some x => x.retainedConflict | none => false)) = true
    · simp only [hCond, ↓reduceIte]
      simp only [Bool.and_eq_true, Bool.not_eq_true'] at hCond
      apply List.mem_filter.mpr
      refine ⟨hs, ?_⟩
      by_cases hEq : s.id = sid
      · exfalso
        cases hFind : snaps.find? (fun x => x.id == sid) with
        | none =>
          have hNotMem := find_none_not_mem_map Snapshot.id snaps sid hFind
          exact hNotMem (hEq ▸ List.mem_map_of_mem hs)
        | some s0 =>
          have ⟨hs0, hks0⟩ := find_some_mem_and_key Snapshot.id snaps sid s0 hFind
          have hSame : s0 = s := uniqueKeys_unique_elem Snapshot.id snaps hU hs0 hs (hks0.trans hEq.symm)
          rw [hFind] at hCond
          simp [hSame, hRet] at hCond
      · exact bne_iff_ne.mpr hEq
    · simp only [hCond]
      exact hs

private theorem cleanupSnaps_preserves_retained (cat : Catalog) (bs : List Branch) (snaps : List Snapshot)
    (hU : UniqueKeys (snaps.map Snapshot.id))
    (s : Snapshot) (hs : s ∈ snaps) (hRet : s.retainedConflict = true) :
    s ∈ cleanupSnaps cat bs snaps := by
  unfold cleanupSnaps
  induction bs generalizing snaps with
  | nil => exact hs
  | cons b tl ih =>
    simp only [List.foldl_cons]
    exact ih _ (cleanupSnapOne_unique cat snaps b hU)
      (cleanupSnapOne_preserves_retained cat snaps b hU s hs hRet)

-- Step-by-step invariant preservation helpers

private theorem stepInitVolume_preserves (cat : Catalog) (name : String) (mode : VolumeMode)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (stepInitVolume cat name mode).2 := by
  unfold stepInitVolume
  split
  · exact hInv
  · split
    · exact hInv
    · dsimp only
      split
      · exact hInv
      · rename_i _ hVolNone hSnapNone
        have hVolNone' : findVolume cat name = none := Option.not_isSome_iff_eq_none.mp hVolNone
        have hSnapNone' : findSnapshot cat (name ++ "-s0") = none := Option.not_isSome_iff_eq_none.mp hSnapNone
        dsimp only
        refine ⟨?_, ?_, hInv.branchUnique, ?_, ?_, ?_, ?_⟩
        · exact ⟨find_none_not_mem_map Volume.name cat.volumes name hVolNone', hInv.volUnique⟩
        · exact ⟨find_none_not_mem_map Snapshot.id cat.snapshots (name ++ "-s0") hSnapNone', hInv.snapUnique⟩
        · intro v hv hMode
          simp only [List.mem_cons] at hv
          rcases hv with rfl | hv'
          · rfl
          · exact hInv.branchableNoLease v hv' hMode
        · intro v hv bid hLease
          simp only [List.mem_cons] at hv
          rcases hv with rfl | hv'
          · cases hLease
          · exact hInv.maintLeaseHasBranch v hv' bid hLease
        · intro b hb
          rcases hInv.branchValid b hb with ⟨v, hv, hrest⟩
          exact ⟨v, List.mem_cons_of_mem _ hv, hrest⟩
        · intro v hv
          simp only [List.mem_cons] at hv
          rcases hv with rfl | hv'
          · exact ⟨{ id := name ++ "-s0", volume := name, parent := none, retainedConflict := false },
              List.mem_cons_self, rfl, rfl⟩
          · rcases hInv.headExists v hv' with ⟨s, hs, hrest⟩
            exact ⟨s, List.mem_cons_of_mem _ hs, hrest⟩

private theorem stepAcquirePermanent_preserves (cat : Catalog) (vol actor : String)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (stepAcquirePermanent cat vol actor).2 := by
  unfold stepAcquirePermanent
  split
  · exact hInv
  · cases hFind : findVolume cat vol with
    | none => exact hInv
    | some v0 =>
      dsimp only
      split
      · exact hInv
      · split
        · exact hInv
        · rename_i _ hModeNe hLeaseNe
          have hMode : v0.mode = .exclusive := by
            cases hm : v0.mode <;> simp [hm] at hModeNe ⊢
          have hLease : v0.lease = .none := by
            cases hl : v0.lease <;> simp [hl] at hLeaseNe ⊢
          have ⟨hv0Mem, hv0Name⟩ := find_some_mem_and_key Volume.name cat.volumes vol v0 hFind
          dsimp only
          refine ⟨?_, hInv.snapUnique, hInv.branchUnique, ?_, ?_, ?_, ?_⟩
          · dsimp only
            rw [map_names_updateVolume _ _ (fun x => { x with lease := .permanent actor }) (fun _ => rfl)]
            exact hInv.volUnique
          · intro w hw hBr
            rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
            by_cases hEq : v.name = vol
            · have hSame := uniqueKeys_unique_elem (·.name) cat.volumes hInv.volUnique hv hv0Mem (hEq.trans hv0Name.symm)
              subst hSame
              simp [hEq, hMode] at hBr
            · have hBeq : (v.name == vol) = false := beq_false_of_ne hEq
              simp only [hBeq, Bool.false_eq_true, ↓reduceIte] at hBr ⊢
              exact hInv.branchableNoLease v hv hBr
          · intro w hw bid hM
            rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
            by_cases hEq : v.name = vol
            · simp [hEq] at hM
            · have hBeq : (v.name == vol) = false := beq_false_of_ne hEq
              simp only [hBeq, Bool.false_eq_true, ↓reduceIte] at hM ⊢
              exact hInv.maintLeaseHasBranch v hv bid hM
          · intro b hb
            rcases hInv.branchValid b hb with ⟨v, hv, hvName, hCom, hMaint⟩
            by_cases hEq : v.name = vol
            · have hSame := uniqueKeys_unique_elem (·.name) cat.volumes hInv.volUnique hv hv0Mem (hEq.trans hv0Name.symm)
              subst hSame
              refine ⟨{ v with lease := .permanent actor }, ?_, hvName, hCom, ?_⟩
              · exact (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [hEq]⟩
              · intro hbM
                have hMLease := (hMaint hbM).2.1
                rw [hLease] at hMLease
                cases hMLease
            · refine ⟨v, ?_, hvName, hCom, hMaint⟩
              exact (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [beq_false_of_ne hEq]⟩
          · intro w hw
            rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
            by_cases hEq : v.name = vol
            · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
              exact hInv.headExists v hv
            · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
              exact hInv.headExists v hv

private theorem stepReleasePermanent_preserves (cat : Catalog) (vol actor : String)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (stepReleasePermanent cat vol actor).2 := by
  unfold stepReleasePermanent
  split
  · exact hInv
  · cases hFind : findVolume cat vol with
    | none => exact hInv
    | some v0 =>
      dsimp only
      split
      · exact hInv
      · rename_i _ hLeaseNe
        have hLease : v0.lease = .permanent actor := by
          cases hl : v0.lease <;> simp [hl] at hLeaseNe ⊢
          exact hLeaseNe
        have ⟨hv0Mem, hv0Name⟩ := find_some_mem_and_key Volume.name cat.volumes vol v0 hFind
        dsimp only
        refine ⟨?_, hInv.snapUnique, hInv.branchUnique, ?_, ?_, ?_, ?_⟩
        · dsimp only
          rw [map_names_updateVolume _ _ (fun x => { x with lease := .none }) (fun _ => rfl)]
          exact hInv.volUnique
        · intro w hw hBr
          rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
          by_cases hEq : v.name = vol
          · simp [hEq]
          · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hBr ⊢
            exact hInv.branchableNoLease v hv hBr
        · intro w hw bid hM
          rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
          by_cases hEq : v.name = vol
          · simp [hEq] at hM
          · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hM ⊢
            exact hInv.maintLeaseHasBranch v hv bid hM
        · intro b hb
          rcases hInv.branchValid b hb with ⟨v, hv, hvName, hCom, hMaint⟩
          by_cases hEq : v.name = vol
          · have hSame := uniqueKeys_unique_elem (·.name) cat.volumes hInv.volUnique hv hv0Mem (hEq.trans hv0Name.symm)
            subst hSame
            refine ⟨{ v with lease := .none }, ?_, hvName, hCom, ?_⟩
            · exact (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [hEq]⟩
            · intro hbM
              have hMLease := (hMaint hbM).2.1
              rw [hLease] at hMLease
              cases hMLease
          · refine ⟨v, ?_, hvName, hCom, hMaint⟩
            exact (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [beq_false_of_ne hEq]⟩
        · intro w hw
          rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
          by_cases hEq : v.name = vol
          · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
            exact hInv.headExists v hv
          · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
            exact hInv.headExists v hv

private theorem stepBranchRw_preserves (cat : Catalog) (vol baseSnap branchId : String) (intent : BranchIntent)
    (ownerSession : Option String := none)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (stepBranchRw cat vol baseSnap branchId intent ownerSession).2 := by
  unfold stepBranchRw
  split
  · exact hInv
  · cases hFindV : findVolume cat vol with
    | none => exact hInv
    | some v0 =>
      dsimp only
      split
      · exact hInv
      · cases hFindS : findSnapshot cat baseSnap with
        | none => exact hInv
        | some snap =>
          dsimp only
          split
          · exact hInv
          · rename_i _ hBrNone _
            have hBrNone' : findBranch cat branchId = none := Option.not_isSome_iff_eq_none.mp hBrNone
            have hBrFresh : branchId ∉ cat.branches.map Branch.id :=
              find_none_not_mem_map Branch.id cat.branches branchId hBrNone'
            have ⟨hv0Mem, hv0Name⟩ := find_some_mem_and_key Volume.name cat.volumes vol v0 hFindV
            cases hMode : v0.mode <;> cases intent
            · -- exclusive, discard
              refine ⟨hInv.volUnique, hInv.snapUnique, ⟨hBrFresh, hInv.branchUnique⟩,
                hInv.branchableNoLease, ?_, ?_, hInv.headExists⟩
              · intro v hv bid hM
                rcases hInv.maintLeaseHasBranch v hv bid hM with ⟨hEx, b, hb, hrest⟩
                exact ⟨hEx, b, List.mem_cons_of_mem _ hb, hrest⟩
              · intro b hb
                simp only [List.mem_cons] at hb
                rcases hb with rfl | hb'
                · refine ⟨v0, hv0Mem, hv0Name, ?_, ?_⟩ <;> intro h <;> cases h
                · exact hInv.branchValid b hb'
            · -- exclusive, commit -> rejected
              exact hInv
            · -- exclusive, maint
              dsimp only
              split
              · exact hInv
              · split
                · exact hInv
                · rename_i hLeaseNe hHeadNe
                  have hLease : v0.lease = .none := by
                    cases hl : v0.lease <;> simp [hl] at hLeaseNe ⊢
                  have hHead : v0.head = baseSnap := by
                    have : (v0.head != baseSnap) = false := Bool.eq_false_iff.mpr hHeadNe
                    simpa [bne_eq_false_iff_eq] using this
                  let newBr : Branch :=
                    { id := branchId, volume := vol, base := baseSnap,
                      intent := .maint, frozen := false, sealedSnap := none,
                      ownerSession := ownerSession }
                  dsimp only
                  refine ⟨?_, hInv.snapUnique, ⟨hBrFresh, hInv.branchUnique⟩, ?_, ?_, ?_, ?_⟩
                  · dsimp only
                    rw [map_names_updateVolume _ _ (fun x => { x with lease := .maint branchId }) (fun _ => rfl)]
                    exact hInv.volUnique
                  · intro w hw hBr
                    rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
                    by_cases hEq : v.name = vol
                    · have hSame := uniqueKeys_unique_elem (·.name) cat.volumes hInv.volUnique hv hv0Mem (hEq.trans hv0Name.symm)
                      subst hSame
                      simp [hEq, hMode] at hBr
                    · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hBr ⊢
                      exact hInv.branchableNoLease v hv hBr
                  · intro w hw bid hM
                    rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
                    by_cases hEq : v.name = vol
                    · have hSame := uniqueKeys_unique_elem (·.name) cat.volumes hInv.volUnique hv hv0Mem (hEq.trans hv0Name.symm)
                      subst hSame
                      simp only [beq_iff_eq.mpr hEq, ↓reduceIte] at hM ⊢
                      injection hM with hBid
                      subst hBid
                      exact ⟨hMode, newBr, List.mem_cons_self, rfl, hv0Name.symm, rfl, hHead.symm⟩
                    · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hM ⊢
                      rcases hInv.maintLeaseHasBranch v hv bid hM with ⟨hEx, b, hb, hrest⟩
                      exact ⟨hEx, b, List.mem_cons_of_mem _ hb, hrest⟩
                  · intro b hb
                    simp only [List.mem_cons] at hb
                    rcases hb with rfl | hb'
                    · refine ⟨{ v0 with lease := .maint branchId }, ?_, hv0Name, ?_, ?_⟩
                      · exact (mem_updateVolume_iff _ _ _ _).mpr ⟨v0, hv0Mem, by simp [hv0Name]⟩
                      · intro h; cases h
                      · intro _; exact ⟨hMode, rfl, hHead.symm⟩
                    · rcases hInv.branchValid b hb' with ⟨v, hv, hvName, hCom, hMaint⟩
                      by_cases hEq : v.name = vol
                      · have hSame := uniqueKeys_unique_elem (·.name) cat.volumes hInv.volUnique hv hv0Mem (hEq.trans hv0Name.symm)
                        subst hSame
                        refine ⟨{ v with lease := .maint branchId }, ?_, hvName, hCom, ?_⟩
                        · exact (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [hEq]⟩
                        · intro hbM
                          have hMLease := (hMaint hbM).2.1
                          rw [hLease] at hMLease
                          cases hMLease
                      · refine ⟨v, ?_, hvName, hCom, hMaint⟩
                        exact (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [beq_false_of_ne hEq]⟩
                  · intro w hw
                    rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
                    by_cases hEq : v.name = vol
                    · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
                      exact hInv.headExists v hv
                    · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
                      exact hInv.headExists v hv
            · -- branchable, discard
              refine ⟨hInv.volUnique, hInv.snapUnique, ⟨hBrFresh, hInv.branchUnique⟩,
                hInv.branchableNoLease, ?_, ?_, hInv.headExists⟩
              · intro v hv bid hM
                rcases hInv.maintLeaseHasBranch v hv bid hM with ⟨hEx, b, hb, hrest⟩
                exact ⟨hEx, b, List.mem_cons_of_mem _ hb, hrest⟩
              · intro b hb
                simp only [List.mem_cons] at hb
                rcases hb with rfl | hb'
                · refine ⟨v0, hv0Mem, hv0Name, ?_, ?_⟩ <;> intro h <;> cases h
                · exact hInv.branchValid b hb'
            · -- branchable, commit
              dsimp only
              split
              · exact hInv
              · refine ⟨hInv.volUnique, hInv.snapUnique, ⟨hBrFresh, hInv.branchUnique⟩,
                  hInv.branchableNoLease, ?_, ?_, hInv.headExists⟩
                · intro v hv bid hM
                  rcases hInv.maintLeaseHasBranch v hv bid hM with ⟨hEx, b, hb, hrest⟩
                  exact ⟨hEx, b, List.mem_cons_of_mem _ hb, hrest⟩
                · intro b hb
                  simp only [List.mem_cons] at hb
                  rcases hb with rfl | hb'
                  · refine ⟨v0, hv0Mem, hv0Name, fun _ => hMode, ?_⟩
                    intro h; cases h
                  · exact hInv.branchValid b hb'
            · -- branchable, maint -> rejected
              exact hInv

private theorem stepSealRo_preserves (cat : Catalog) (branchId newSnapId : String)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (stepSealRo cat branchId newSnapId).2 := by
  unfold stepSealRo
  split
  · exact hInv
  · cases hFindB : findBranch cat branchId with
    | none => exact hInv
    | some b0 =>
      dsimp only
      split
      · exact hInv
      · split
        · exact hInv
        · split
          · exact hInv
          · rename_i _ _ _ hSnapNone
            have hSnapNone' : findSnapshot cat newSnapId = none := Option.not_isSome_iff_eq_none.mp hSnapNone
            have hSnapFresh : newSnapId ∉ cat.snapshots.map Snapshot.id :=
              find_none_not_mem_map Snapshot.id cat.snapshots newSnapId hSnapNone'
            dsimp only
            refine ⟨hInv.volUnique, ⟨hSnapFresh, hInv.snapUnique⟩, ?_,
              hInv.branchableNoLease, ?_, ?_, ?_⟩
            · dsimp only
              rw [map_ids_updateBranch _ _ (fun x => { x with frozen := true, sealedSnap := some newSnapId }) (fun _ => rfl)]
              exact hInv.branchUnique
            · intro v hv bid hM
              rcases hInv.maintLeaseHasBranch v hv bid hM with ⟨hEx, b, hb, hBid, hVol, hInt, hBase⟩
              refine ⟨hEx, if b.id == branchId then { b with frozen := true, sealedSnap := some newSnapId } else b,
                (mem_updateBranch_iff _ _ _ _).mpr ⟨b, hb, rfl⟩, ?_⟩
              by_cases hEq : b.id = branchId
              · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
                exact ⟨hBid, hVol, hInt, hBase⟩
              · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
                exact ⟨hBid, hVol, hInt, hBase⟩
            · intro w hw
              rcases (mem_updateBranch_iff _ _ _ _).mp hw with ⟨b, hb, rfl⟩
              by_cases hEq : b.id = branchId
              · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
                exact hInv.branchValid b hb
              · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
                exact hInv.branchValid b hb
            · intro v hv
              rcases hInv.headExists v hv with ⟨s, hs, hrest⟩
              exact ⟨s, List.mem_cons_of_mem _ hs, hrest⟩

private theorem stepCasHead_preserves (cat : Catalog) (vol expectedBase newSnap : String)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (stepCasHead cat vol expectedBase newSnap).2 := by
  unfold stepCasHead
  split
  · exact hInv
  · cases hFindV : findVolume cat vol with
    | none => exact hInv
    | some v0 =>
      dsimp only
      cases hFindS : findSnapshot cat newSnap with
      | none => exact hInv
      | some snap0 =>
        dsimp only
        split
        · exact hInv
        · rename_i _ hSnapVolNe
          have hSnapVol : snap0.volume = vol := by
            have : (snap0.volume != vol) = false := Bool.eq_false_iff.mpr hSnapVolNe
            simpa [bne_eq_false_iff_eq] using this
          have ⟨hv0Mem, hv0Name⟩ := find_some_mem_and_key Volume.name cat.volumes vol v0 hFindV
          have ⟨hs0Mem, hs0Id⟩ := find_some_mem_and_key Snapshot.id cat.snapshots newSnap snap0 hFindS
          cases hVal : validateCasCommit v0 expectedBase (findBranchBySealedSnap cat newSnap) with
          | errInvalidId | errAlreadyExists | errNotFound | errPolicyViolation | errLeaseConflict | errBranchInUse | errCasConflict =>
            exact hInv
          | ok =>
            dsimp only
            split
            · -- CAS conflict: v0.head != expectedBase
              rename_i hHeadNe
              have hHeadDiff : v0.head ≠ expectedBase := bne_iff_ne.mp hHeadNe
              cases hOwn : findBranchBySealedSnap cat newSnap with
              | none =>
                dsimp only
                refine ⟨hInv.volUnique, ?_, hInv.branchUnique, hInv.branchableNoLease,
                  hInv.maintLeaseHasBranch, hInv.branchValid, ?_⟩
                · dsimp only
                  rw [map_ids_updateSnapshot _ _ (fun s => { s with retainedConflict := true, tainted := s.tainted || false }) (fun _ => rfl)]
                  exact hInv.snapUnique
                · intro v hv
                  rcases hInv.headExists v hv with ⟨s, hs, hSid, hSvol⟩
                  refine ⟨if s.id == newSnap then { s with retainedConflict := true, tainted := s.tainted || false } else s,
                    (mem_updateSnapshot_iff _ _ _ _).mpr ⟨s, hs, rfl⟩, ?_⟩
                  by_cases hEq : s.id = newSnap
                  · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
                    exact ⟨hSid, hSvol⟩
                  · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
                    exact ⟨hSid, hSvol⟩
              | some b0 =>
                dsimp only
                have hb0Mem : b0 ∈ cat.branches := List.mem_of_find?_eq_some hOwn
                rw [hOwn] at hVal
                have hb0NotMaint : b0.intent ≠ .maint := by
                  intro hb0M
                  rcases hInv.branchValid b0 hb0Mem with ⟨vb, hvbMem, hvbName, _, hvbMaint⟩
                  have hBaseEqHead : b0.base = vb.head := (hvbMaint hb0M).2.2
                  simp only [validateCasCommit] at hVal
                  split at hVal
                  · cases hVal
                  · split at hVal
                    · cases hVal
                    · rename_i hVolFroz hBaseCheck
                      have hb0Vol : b0.volume = v0.name := by
                        simp only [Bool.or_eq_true, bne_iff_ne, Bool.not_eq_true'] at hVolFroz
                        exact Classical.byContradiction (fun h => hVolFroz (Or.inl h))
                      have hb0Base : b0.base = expectedBase := by
                        have : (b0.base != expectedBase) = false := Bool.eq_false_iff.mpr hBaseCheck
                        simpa [bne_eq_false_iff_eq] using this
                      have hSameV : vb = v0 :=
                        uniqueKeys_unique_elem Volume.name cat.volumes hInv.volUnique hvbMem hv0Mem
                          (hvbName.trans hb0Vol)
                      subst hSameV
                      exact hHeadDiff (hBaseEqHead.symm.trans hb0Base)
                refine ⟨hInv.volUnique, ?_, uniqueKeys_filter Branch.id _ _ hInv.branchUnique,
                  hInv.branchableNoLease, ?_, ?_, ?_⟩
                · dsimp only
                  rw [map_ids_updateSnapshot _ _ (fun s => { s with retainedConflict := true, tainted := s.tainted || b0.tainted }) (fun _ => rfl)]
                  exact hInv.snapUnique
                · intro v hv bid hM
                  rcases hInv.maintLeaseHasBranch v hv bid hM with ⟨hEx, b, hb, hBid, hBvol, hBint, hBbase⟩
                  have hbNe : b.id ≠ b0.id := by
                    intro hEq
                    have hSameB := uniqueKeys_unique_elem Branch.id cat.branches hInv.branchUnique hb hb0Mem hEq
                    subst hSameB
                    exact hb0NotMaint hBint
                  exact ⟨hEx, b, List.mem_filter.mpr ⟨hb, bne_iff_ne.mpr hbNe⟩, hBid, hBvol, hBint, hBbase⟩
                · intro b hb
                  exact hInv.branchValid b (List.mem_filter.mp hb).1
                · intro v hv
                  rcases hInv.headExists v hv with ⟨s, hs, hSid, hSvol⟩
                  refine ⟨if s.id == newSnap then { s with retainedConflict := true, tainted := s.tainted || b0.tainted } else s,
                    (mem_updateSnapshot_iff _ _ _ _).mpr ⟨s, hs, rfl⟩, ?_⟩
                  by_cases hEq : s.id = newSnap
                  · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
                    exact ⟨hSid, hSvol⟩
                  · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
                    exact ⟨hSid, hSvol⟩
            · -- CAS succeeds: v0.head == expectedBase
              cases hOwn : findBranchBySealedSnap cat newSnap with
              | none =>
                dsimp only
                rw [hOwn] at hVal
                have hv0Branchable : v0.mode = .branchable := by
                  simp only [validateCasCommit] at hVal
                  cases hm : v0.mode <;> simp [hm] at hVal ⊢
                have hv0LeaseNone : v0.lease = .none := hInv.branchableNoLease v0 hv0Mem hv0Branchable
                refine ⟨?_, ?_, hInv.branchUnique, ?_, ?_, ?_, ?_⟩
                · dsimp only
                  rw [map_names_updateVolume _ _ (fun x => { x with head := newSnap, lease := x.lease }) (fun _ => rfl)]
                  exact hInv.volUnique
                · dsimp only
                  rw [map_ids_updateSnapshot _ _ (fun s => { s with tainted := s.tainted || false }) (fun _ => rfl)]
                  exact hInv.snapUnique
                · intro w hw hBr
                  rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
                  by_cases hEq : v.name = vol
                  · simp only [beq_iff_eq.mpr hEq, ↓reduceIte] at hBr ⊢
                    exact hInv.branchableNoLease v hv hBr
                  · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hBr ⊢
                    exact hInv.branchableNoLease v hv hBr
                · intro w hw bid hM
                  rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
                  by_cases hEq : v.name = vol
                  · have hSame := uniqueKeys_unique_elem Volume.name cat.volumes hInv.volUnique hv hv0Mem (hEq.trans hv0Name.symm)
                    subst hSame
                    simp [hEq, hv0LeaseNone] at hM
                  · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hM ⊢
                    exact hInv.maintLeaseHasBranch v hv bid hM
                · intro b hb
                  rcases hInv.branchValid b hb with ⟨v, hv, hvName, hCom, hMaint⟩
                  by_cases hEq : v.name = vol
                  · have hSame := uniqueKeys_unique_elem Volume.name cat.volumes hInv.volUnique hv hv0Mem (hEq.trans hv0Name.symm)
                    subst hSame
                    refine ⟨{ v with head := newSnap, lease := v.lease }, ?_, hvName, hCom, ?_⟩
                    · exact (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [hEq]⟩
                    · intro hbM
                      have hEx := (hMaint hbM).1
                      rw [hv0Branchable] at hEx
                      cases hEx
                  · refine ⟨v, ?_, hvName, hCom, hMaint⟩
                    exact (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [beq_false_of_ne hEq]⟩
                · intro w hw
                  rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
                  by_cases hEq : v.name = vol
                  · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
                    exact ⟨{ snap0 with tainted := snap0.tainted || false },
                      (mem_updateSnapshot_iff _ _ _ _).mpr ⟨snap0, hs0Mem, by simp [hs0Id]⟩,
                      hs0Id, hSnapVol.trans hEq.symm⟩
                  · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
                    rcases hInv.headExists v hv with ⟨s, hs, hSid, hSvol⟩
                    refine ⟨if s.id == newSnap then { s with tainted := s.tainted || false } else s,
                      (mem_updateSnapshot_iff _ _ _ _).mpr ⟨s, hs, rfl⟩, ?_⟩
                    by_cases hEqS : s.id = newSnap
                    · simp only [beq_iff_eq.mpr hEqS, ↓reduceIte]; exact ⟨hSid, hSvol⟩
                    · simp only [beq_false_of_ne hEqS, Bool.false_eq_true, ↓reduceIte]; exact ⟨hSid, hSvol⟩
              | some b0 =>
                dsimp only
                have hb0Mem : b0 ∈ cat.branches := List.mem_of_find?_eq_some hOwn
                rw [hOwn] at hVal
                have hModeCase :
                    (v0.mode = .exclusive ∧ b0.intent = .maint ∧ v0.lease = .maint b0.id ∧ b0.volume = v0.name) ∨
                    (v0.mode = .branchable ∧ b0.intent = .commit ∧ v0.lease = .none ∧ b0.volume = v0.name) := by
                  simp only [validateCasCommit] at hVal
                  split at hVal
                  · cases hVal
                  · split at hVal
                    · cases hVal
                    · rename_i hVolFroz _
                      have hb0Vol : b0.volume = v0.name := by
                        simp only [Bool.or_eq_true, bne_iff_ne, Bool.not_eq_true'] at hVolFroz
                        exact Classical.byContradiction (fun h => hVolFroz (Or.inl h))
                      cases hm : v0.mode <;> cases hi : b0.intent <;> simp [hm, hi] at hVal
                      · left
                        have hEqLease : v0.lease = .maint b0.id := by
                          by_cases hl : v0.lease = .maint b0.id
                          · exact hl
                          · simp [hl] at hVal
                        exact ⟨rfl, rfl, hEqLease, hb0Vol⟩
                      · right
                        have hEqLease : v0.lease = .none := by
                          by_cases hl : v0.lease = .none
                          · exact hl
                          · simp [hl] at hVal
                        exact ⟨rfl, rfl, hEqLease, hb0Vol⟩
                refine ⟨?_, ?_, uniqueKeys_filter Branch.id _ _ hInv.branchUnique, ?_, ?_, ?_, ?_⟩
                · dsimp only
                  rw [map_names_updateVolume _ _ (fun x =>
                    { x with head := newSnap, lease := if x.lease == .maint b0.id then .none else x.lease }) (fun _ => rfl)]
                  exact hInv.volUnique
                · dsimp only
                  rw [map_ids_updateSnapshot _ _ (fun s => { s with tainted := s.tainted || b0.tainted }) (fun _ => rfl)]
                  exact hInv.snapUnique
                · intro w hw hBr
                  rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
                  by_cases hEq : v.name = vol
                  · simp only [beq_iff_eq.mpr hEq, ↓reduceIte] at hBr ⊢
                    have hl := hInv.branchableNoLease v hv hBr
                    simp [hl]
                  · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hBr ⊢
                    exact hInv.branchableNoLease v hv hBr
                · intro w hw bid hM
                  rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
                  by_cases hEq : v.name = vol
                  · have hSame := uniqueKeys_unique_elem (·.name) cat.volumes hInv.volUnique hv hv0Mem (hEq.trans hv0Name.symm)
                    subst hSame
                    simp only [beq_iff_eq.mpr hEq, ↓reduceIte] at hM ⊢
                    rcases hModeCase with ⟨_, _, hL, _⟩ | ⟨_, _, hL, _⟩
                    · simp [hL] at hM
                    · simp [hL] at hM
                  · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hM ⊢
                    rcases hInv.maintLeaseHasBranch v hv bid hM with ⟨hEx, b, hb, hBid, hBvol, hBint, hBbase⟩
                    have hbNe : b.id ≠ b0.id := by
                      intro hEqB
                      have hSameB := uniqueKeys_unique_elem (·.id) cat.branches hInv.branchUnique hb hb0Mem hEqB
                      subst hSameB
                      rcases hModeCase with ⟨_, _, _, hVol0⟩ | ⟨_, _, _, hVol0⟩
                      · exact hEq (hBvol.symm.trans (hVol0.trans hv0Name))
                      · exact hEq (hBvol.symm.trans (hVol0.trans hv0Name))
                    exact ⟨hEx, b, List.mem_filter.mpr ⟨hb, bne_iff_ne.mpr hbNe⟩, hBid, hBvol, hBint, hBbase⟩
                · intro b hb
                  have ⟨hbOrig, hbNeB0⟩ := List.mem_filter.mp hb
                  have hbNe : b.id ≠ b0.id := bne_iff_ne.mp hbNeB0
                  rcases hInv.branchValid b hbOrig with ⟨v, hv, hvName, hCom, hMaint⟩
                  by_cases hEq : v.name = vol
                  · have hSame := uniqueKeys_unique_elem (·.name) cat.volumes hInv.volUnique hv hv0Mem (hEq.trans hv0Name.symm)
                    subst hSame
                    refine ⟨{ v with head := newSnap, lease := if v.lease == .maint b0.id then .none else v.lease },
                      (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [hEq]⟩, hvName, hCom, ?_⟩
                    intro hbM
                    have hMLease := (hMaint hbM).2.1
                    rcases hModeCase with ⟨_, _, hL, _⟩ | ⟨hBr0, _, _, _⟩
                    · rw [hL] at hMLease
                      injection hMLease with hSameId
                      exact absurd hSameId.symm hbNe
                    · have hEx := (hMaint hbM).1
                      rw [hBr0] at hEx
                      cases hEx
                  · refine ⟨v, (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [beq_false_of_ne hEq]⟩,
                      hvName, hCom, hMaint⟩
                · intro w hw
                  rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
                  by_cases hEq : v.name = vol
                  · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
                    exact ⟨{ snap0 with tainted := snap0.tainted || b0.tainted },
                      (mem_updateSnapshot_iff _ _ _ _).mpr ⟨snap0, hs0Mem, by simp [hs0Id]⟩,
                      hs0Id, hSnapVol.trans hEq.symm⟩
                  · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
                    rcases hInv.headExists v hv with ⟨s, hs, hSid, hSvol⟩
                    refine ⟨if s.id == newSnap then { s with tainted := s.tainted || b0.tainted } else s,
                      (mem_updateSnapshot_iff _ _ _ _).mpr ⟨s, hs, rfl⟩, ?_⟩
                    by_cases hEqS : s.id = newSnap
                    · simp only [beq_iff_eq.mpr hEqS, ↓reduceIte]; exact ⟨hSid, hSvol⟩
                    · simp only [beq_false_of_ne hEqS, Bool.false_eq_true, ↓reduceIte]; exact ⟨hSid, hSvol⟩

private theorem stepDiscardBranch_preserves (cat : Catalog) (branchId : String)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (stepDiscardBranch cat branchId).2 := by
  unfold stepDiscardBranch
  split
  · exact hInv
  · cases hFindB : findBranch cat branchId with
    | none => exact hInv
    | some b0 =>
      dsimp only
      split
      · exact hInv
      · have ⟨hb0Mem, hb0Id⟩ := find_some_mem_and_key Branch.id cat.branches branchId b0 hFindB
        refine ⟨?_, ?_, uniqueKeys_filter Branch.id _ _ hInv.branchUnique, ?_, ?_, ?_, ?_⟩
        · dsimp only
          rw [map_names_updateVolume _ _ (fun x =>
            if x.lease == .maint branchId then { x with lease := .none } else x) (fun v => by split <;> rfl)]
          exact hInv.volUnique
        · cases b0.sealedSnap with
          | none => exact hInv.snapUnique
          | some sid =>
            dsimp only
            split
            · exact uniqueKeys_filter Snapshot.id _ _ hInv.snapUnique
            · exact hInv.snapUnique
        · intro w hw hBr
          rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
          by_cases hEq : v.name = b0.volume
          · simp only [beq_iff_eq.mpr hEq, ↓reduceIte] at hBr ⊢
            by_cases hL : v.lease = .maint branchId
            · simp [hL]
            · simp only [beq_false_of_ne hL, Bool.false_eq_true, ↓reduceIte] at hBr ⊢
              exact hInv.branchableNoLease v hv hBr
          · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hBr ⊢
            exact hInv.branchableNoLease v hv hBr
        · intro w hw bid hM
          rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
          by_cases hEq : v.name = b0.volume
          · simp only [beq_iff_eq.mpr hEq, ↓reduceIte] at hM ⊢
            by_cases hL : v.lease = .maint branchId
            · simp [hL] at hM
            · simp only [beq_false_of_ne hL, Bool.false_eq_true, ↓reduceIte] at hM ⊢
              rcases hInv.maintLeaseHasBranch v hv bid hM with ⟨hEx, b, hb, hBid, hBvol, hBint, hBbase⟩
              have hbNe : b.id ≠ branchId := by
                intro hEqId
                rw [hBid] at hEqId
                rw [hEqId] at hM
                exact hL hM
              exact ⟨hEx, b, List.mem_filter.mpr ⟨hb, bne_iff_ne.mpr hbNe⟩, hBid, hBvol, hBint, hBbase⟩
          · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hM ⊢
            rcases hInv.maintLeaseHasBranch v hv bid hM with ⟨hEx, b, hb, hBid, hBvol, hBint, hBbase⟩
            have hbNe : b.id ≠ branchId := by
              intro hEqId
              have hSameB := uniqueKeys_unique_elem (·.id) cat.branches hInv.branchUnique hb hb0Mem (hEqId.trans hb0Id.symm)
              subst hSameB
              exact hEq hBvol.symm
            exact ⟨hEx, b, List.mem_filter.mpr ⟨hb, bne_iff_ne.mpr hbNe⟩, hBid, hBvol, hBint, hBbase⟩
        · intro b hb
          have ⟨hbOrig, hbNe⟩ := List.mem_filter.mp hb
          have hbNe' : b.id ≠ branchId := bne_iff_ne.mp hbNe
          rcases hInv.branchValid b hbOrig with ⟨v, hv, hvName, hCom, hMaint⟩
          by_cases hEq : v.name = b0.volume
          · refine ⟨if v.lease == .maint branchId then { v with lease := .none } else v,
              (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [hEq]⟩, ?_, ?_, ?_⟩
            · split <;> exact hvName
            · intro hc; split <;> exact hCom hc
            · intro hm
              have ⟨hEx, hML, hBase⟩ := hMaint hm
              have hNotB0 : v.lease ≠ .maint branchId := by
                rw [hML]
                intro hEqL
                injection hEqL with hIdEq
                exact hbNe' hIdEq
              simp only [beq_false_of_ne hNotB0, Bool.false_eq_true, ↓reduceIte]
              exact ⟨hEx, hML, hBase⟩
          · refine ⟨v, (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [beq_false_of_ne hEq]⟩,
              hvName, hCom, hMaint⟩
        · intro w hw
          rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
          have hHeadEq : (if v.name == b0.volume then
              if v.lease == .maint branchId then { v with lease := .none } else v
            else v).head = v.head ∧
            (if v.name == b0.volume then
              if v.lease == .maint branchId then { v with lease := .none } else v
            else v).name = v.name := by
            split
            · split <;> exact ⟨rfl, rfl⟩
            · exact ⟨rfl, rfl⟩
          rw [hHeadEq.1, hHeadEq.2]
          rcases hInv.headExists v hv with ⟨s, hs, hSid, hSvol⟩
          cases b0.sealedSnap with
          | none => exact ⟨s, hs, hSid, hSvol⟩
          | some sid =>
            dsimp only
            split
            · rename_i hNotHead
              have hNotHead' : isHead cat sid = false := Bool.eq_false_iff.mpr (by
                intro h; simp [h] at hNotHead)
              have hNe : s.id ≠ sid := hSid ▸ isHead_false_ne cat sid hNotHead' v hv
              exact ⟨s, List.mem_filter.mpr ⟨hs, bne_iff_ne.mpr hNe⟩, hSid, hSvol⟩
            · exact ⟨s, hs, hSid, hSvol⟩

private theorem stepUpdateBranchMeta_preserves (cat : Catalog) (branchId : String) (f : Branch → Branch)
    (hId : ∀ b, (f b).id = b.id)
    (hVol : ∀ b, (f b).volume = b.volume)
    (hBase : ∀ b, (f b).base = b.base)
    (hIntent : ∀ b, (f b).intent = b.intent)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant { cat with branches := updateBranch cat.branches branchId f } := by
  refine ⟨hInv.volUnique, hInv.snapUnique, ?_, hInv.branchableNoLease, ?_, ?_, hInv.headExists⟩
  · rw [map_ids_updateBranch _ _ f hId]
    exact hInv.branchUnique
  · intro v hv bid hM
    rcases hInv.maintLeaseHasBranch v hv bid hM with ⟨hEx, b, hb, hBid, hbVol, hbInt, hbBase⟩
    refine ⟨hEx, if b.id == branchId then f b else b,
      (mem_updateBranch_iff _ _ _ _).mpr ⟨b, hb, rfl⟩, ?_⟩
    by_cases hEq : b.id = branchId
    · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
      exact ⟨(hId b).trans hBid, (hVol b).trans hbVol, (hIntent b).trans hbInt, (hBase b).trans hbBase⟩
    · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
      exact ⟨hBid, hbVol, hbInt, hbBase⟩
  · intro w hw
    rcases (mem_updateBranch_iff _ _ _ _).mp hw with ⟨b, hb, rfl⟩
    by_cases hEq : b.id = branchId
    · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
      rw [hVol b, hIntent b, hId b, hBase b]
      exact hInv.branchValid b hb
    · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
      exact hInv.branchValid b hb

private theorem stepAttachBranch_preserves (cat : Catalog) (branchId : String) (pid : Nat)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (stepAttachBranch cat branchId pid).2 := by
  unfold stepAttachBranch
  split
  · exact hInv
  · split
    · exact hInv
    · cases findBranch cat branchId with
      | none => exact hInv
      | some b =>
        dsimp only
        split
        · exact hInv
        · split
          · exact hInv
          · exact stepUpdateBranchMeta_preserves cat branchId
              (fun x => { x with attachedPid := some pid })
              (fun _ => rfl) (fun _ => rfl) (fun _ => rfl) (fun _ => rfl) hInv

private theorem stepDetachBranch_preserves (cat : Catalog) (branchId : String)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (stepDetachBranch cat branchId).2 := by
  unfold stepDetachBranch
  split
  · exact hInv
  · cases findBranch cat branchId with
    | none => exact hInv
    | some _ =>
      exact stepUpdateBranchMeta_preserves cat branchId
        (fun x => { x with attachedPid := none })
        (fun _ => rfl) (fun _ => rfl) (fun _ => rfl) (fun _ => rfl) hInv

private theorem stepSetBranchTainted_preserves (cat : Catalog) (branchId : String) (tainted : Bool)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (stepSetBranchTainted cat branchId tainted).2 := by
  unfold stepSetBranchTainted
  split
  · exact hInv
  · cases findBranch cat branchId with
    | none => exact hInv
    | some _ =>
      exact stepUpdateBranchMeta_preserves cat branchId
        (fun x => { x with tainted := tainted })
        (fun _ => rfl) (fun _ => rfl) (fun _ => rfl) (fun _ => rfl) hInv

private theorem stepRewindVolume_preserves (cat : Catalog) (vol snapshotId : String)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (stepRewindVolume cat vol snapshotId).2 := by
  unfold stepRewindVolume
  split
  · exact hInv
  · cases hFindV : findVolume cat vol with
    | none => exact hInv
    | some v0 =>
      dsimp only
      split
      · exact hInv
      · rename_i hLeaseNotNe
        have hv0Lease : v0.lease = .none := by
          have : (v0.lease != .none) = false := Bool.eq_false_iff.mpr hLeaseNotNe
          simpa [bne_eq_false_iff_eq] using this
        have ⟨hv0Mem, hv0Name⟩ := find_some_mem_and_key Volume.name cat.volumes vol v0 hFindV
        cases hFindS : findSnapshot cat snapshotId with
        | none => exact hInv
        | some s0 =>
          dsimp only
          split
          · exact hInv
          · rename_i hSnapVolNotNe
            have hs0Vol : s0.volume = vol := by
              have : (s0.volume != vol) = false := Bool.eq_false_iff.mpr hSnapVolNotNe
              simpa [bne_eq_false_iff_eq] using this
            have ⟨hs0Mem, hs0Id⟩ := find_some_mem_and_key Snapshot.id cat.snapshots snapshotId s0 hFindS
            refine ⟨?_, hInv.snapUnique, hInv.branchUnique, ?_, ?_, ?_, ?_⟩
            · dsimp only
              rw [map_names_updateVolume _ _ (fun x => { x with head := snapshotId }) (fun _ => rfl)]
              exact hInv.volUnique
            · intro w hw hBr
              rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
              by_cases hEq : v.name = vol
              · simp only [beq_iff_eq.mpr hEq, ↓reduceIte] at hBr ⊢
                exact hInv.branchableNoLease v hv hBr
              · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hBr ⊢
                exact hInv.branchableNoLease v hv hBr
            · intro w hw bid hM
              rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
              by_cases hEq : v.name = vol
              · have hSame := uniqueKeys_unique_elem Volume.name cat.volumes hInv.volUnique hv hv0Mem (hEq.trans hv0Name.symm)
                subst hSame
                simp [hEq, hv0Lease] at hM
              · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hM ⊢
                exact hInv.maintLeaseHasBranch v hv bid hM
            · intro b hb
              rcases hInv.branchValid b hb with ⟨v, hv, hvName, hCom, hMaint⟩
              by_cases hEq : v.name = vol
              · have hSame := uniqueKeys_unique_elem Volume.name cat.volumes hInv.volUnique hv hv0Mem (hEq.trans hv0Name.symm)
                subst hSame
                refine ⟨{ v with head := snapshotId }, (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [hEq]⟩, hvName, hCom, ?_⟩
                intro hbM
                have hL := (hMaint hbM).2.1
                rw [hv0Lease] at hL
                cases hL
              · refine ⟨v, (mem_updateVolume_iff _ _ _ _).mpr ⟨v, hv, by simp [beq_false_of_ne hEq]⟩, hvName, hCom, hMaint⟩
            · intro w hw
              rcases (mem_updateVolume_iff _ _ _ _).mp hw with ⟨v, hv, rfl⟩
              by_cases hEq : v.name = vol
              · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
                exact ⟨s0, hs0Mem, hs0Id, hs0Vol.trans hEq.symm⟩
              · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
                exact hInv.headExists v hv

private theorem stepDeleteSnapshot_preserves (cat : Catalog) (snapId : String)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (stepDeleteSnapshot cat snapId).2 := by
  unfold stepDeleteSnapshot
  split
  · exact hInv
  · split
    · exact hInv
    · split
      · exact hInv
      · rename_i _ _ hNotPinned
        have hNotHead : cat.volumes.any (fun v => v.head == snapId) = false := by
          simp only [Bool.or_eq_true, not_or] at hNotPinned
          exact Bool.eq_false_iff.mpr hNotPinned.1.1
        refine ⟨hInv.volUnique,
          uniqueKeys_filter Snapshot.id (fun s => s.id != snapId) cat.snapshots hInv.snapUnique,
          hInv.branchUnique, hInv.branchableNoLease, hInv.maintLeaseHasBranch, hInv.branchValid, ?_⟩
        intro v hv
        rcases hInv.headExists v hv with ⟨s, hs, hSid, hSvol⟩
        have hNe : s.id ≠ snapId := by
          intro hEq
          have hAny : cat.volumes.any (fun w => w.head == snapId) = true :=
            List.any_eq_true.mpr ⟨v, hv, beq_iff_eq.mpr (hSid.symm.trans hEq)⟩
          rw [hNotHead] at hAny
          cases hAny
        exact ⟨s, List.mem_filter.mpr ⟨hs, bne_iff_ne.mpr hNe⟩, hSid, hSvol⟩

private theorem stepCleanupUncommitted_preserves (cat : Catalog)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (stepCleanupUncommitted cat).2 := by
  unfold stepCleanupUncommitted
  dsimp only
  refine ⟨?_, cleanupSnaps_unique cat cat.branches cat.snapshots hInv.snapUnique, trivial, ?_, ?_, ?_, ?_⟩
  · have hMap : (cat.volumes.map (fun v => { v with lease := .none })).map (·.name) =
        cat.volumes.map (·.name) := by
      rw [List.map_map]; rfl
    rw [hMap]
    exact hInv.volUnique
  · intro w hw _
    rcases List.mem_map.mp hw with ⟨v, _, rfl⟩
    rfl
  · intro w hw bid hM
    rcases List.mem_map.mp hw with ⟨v, _, rfl⟩
    cases hM
  · intro b hb
    cases hb
  · intro w hw
    rcases List.mem_map.mp hw with ⟨v, hv, rfl⟩
    rcases hInv.headExists v hv with ⟨s, hs, hSid, hSvol⟩
    have hIsHead : isHead cat s.id = true := by
      unfold isHead
      exact List.any_eq_true.mpr ⟨v, hv, beq_iff_eq.mpr hSid.symm⟩
    exact ⟨s, cleanupSnaps_preserves_head cat cat.branches cat.snapshots s hs hIsHead, hSid, hSvol⟩

-- Universal Kernel-Checked Theorems

/-- Base case: the empty catalog trivially satisfies the State Exclusivity and catalog consistency
    invariant (`ExclusivityInvariant`). -/
theorem empty_catalog_valid : ExclusivityInvariant Catalog.empty := by
  refine ⟨trivial, trivial, trivial, ?_, ?_, ?_, ?_⟩
  · intro _ h; cases h
  · intro _ h; cases h
  · intro _ h; cases h
  · intro _ h; cases h

/-- Single-step soundness (§4 Invariants #3 & #4): every catalog transition (`initVolume`,
    `acquirePermanent`, `releasePermanent`, `branchRw`, `sealRo`, `casHead`, `discardBranch`,
    `cleanupUncommitted`) preserves `ExclusivityInvariant`. -/
theorem exclusivity_preserved_step (cat : Catalog) (s : Step)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (step cat s).2 := by
  cases s with
  | initVolume name mode => exact stepInitVolume_preserves cat name mode hInv
  | acquirePermanent vol actor => exact stepAcquirePermanent_preserves cat vol actor hInv
  | releasePermanent vol actor => exact stepReleasePermanent_preserves cat vol actor hInv
  | branchRw vol baseSnap branchId intent ownerSession =>
    exact stepBranchRw_preserves cat vol baseSnap branchId intent ownerSession hInv
  | sealRo branchId newSnapId => exact stepSealRo_preserves cat branchId newSnapId hInv
  | casHead vol expectedBase newSnap => exact stepCasHead_preserves cat vol expectedBase newSnap hInv
  | discardBranch branchId => exact stepDiscardBranch_preserves cat branchId hInv
  | attachBranch branchId pid => exact stepAttachBranch_preserves cat branchId pid hInv
  | detachBranch branchId => exact stepDetachBranch_preserves cat branchId hInv
  | setBranchTainted branchId tainted => exact stepSetBranchTainted_preserves cat branchId tainted hInv
  | rewindVolume vol snapshotId => exact stepRewindVolume_preserves cat vol snapshotId hInv
  | deleteSnapshot snapId => exact stepDeleteSnapshot_preserves cat snapId hInv
  | cleanupUncommitted => exact stepCleanupUncommitted_preserves cat hInv

/-- Unreferenced snapshot deletion guard: deleting a valid snapshot that exists and is pinned by
    any volume HEAD, active branch (`base` or `sealedSnap`), or child snapshot (`parent`) always
    returns `.errPolicyViolation` and leaves the catalog unchanged. -/
theorem deleteSnapshot_never_removes_head_or_pinned
    (cat : Catalog) (snapId : String)
    (hValid : isValidId snapId = true)
    (hExists : (findSnapshot cat snapId).isSome = true)
    (hPinned :
      cat.volumes.any (fun v => v.head == snapId) = true ∨
      cat.branches.any (fun b => b.base == snapId || b.sealedSnap == some snapId) = true ∨
      cat.snapshots.any (fun s => s.parent == some snapId) = true) :
    step cat (.deleteSnapshot snapId) = (.errPolicyViolation, cat) := by
  have hPinBool :
      (cat.volumes.any (fun v => v.head == snapId) ||
       cat.branches.any (fun b => b.base == snapId || b.sealedSnap == some snapId) ||
       cat.snapshots.any (fun s => s.parent == some snapId)) = true := by
    rcases hPinned with h | h | h <;> simp [h]
  have hNotNone : (findSnapshot cat snapId).isNone = false := by
    cases h : findSnapshot cat snapId <;> simp [h] at hExists ⊢
  simp [step, stepDeleteSnapshot, hValid, hNotNone, hPinBool]

/-- Multi-step trace soundness (§4 Invariants #3 & #4): by induction over arbitrary finite command
    sequences `List Step`, any execution starting from a valid catalog preserves
    `ExclusivityInvariant` at every step and in the final catalog. -/
theorem exclusivity_preserved_trace (cat : Catalog) (steps : List Step)
    (hInv : ExclusivityInvariant cat) :
    ExclusivityInvariant (runTrace cat steps).2 := by
  induction steps generalizing cat with
  | nil => exact hInv
  | cons s rest ih =>
    simp only [runTrace]
    exact ih (step cat s).2 (exclusivity_preserved_step cat s hInv)

/-- No two exclusive writers (§4 Invariant #3): in any valid catalog, (1) at most one `maint` branch
    can exist on a volume, (2) acquiring a `permanent` lease while a `maint` branch is active fails
    with `errLeaseConflict`, and (3) opening a `maint` branch while any `permanent` or `maint` lease
    is held fails and leaves the catalog unchanged. -/
theorem no_two_exclusive_writers (cat : Catalog) (hInv : ExclusivityInvariant cat) :
    (∀ b1 ∈ cat.branches, ∀ b2 ∈ cat.branches,
      b1.volume = b2.volume → b1.intent = .maint → b2.intent = .maint → b1.id = b2.id) ∧
    (∀ v ∈ cat.volumes, ∀ b ∈ cat.branches, ∀ actor,
      b.volume = v.name → b.intent = .maint →
      isValidId v.name = true → isValidId actor = true →
      step cat (.acquirePermanent v.name actor) = (.errLeaseConflict, cat)) ∧
    (∀ v ∈ cat.volumes, ∀ baseSnap branchId,
      v.mode = .exclusive → v.lease ≠ .none →
      (step cat (.branchRw v.name baseSnap branchId .maint)).1 ≠ .ok ∧
      (step cat (.branchRw v.name baseSnap branchId .maint)).2 = cat) := by
  refine ⟨?_, ?_, ?_⟩
  · intro b1 hb1 b2 hb2 hVol hM1 hM2
    rcases hInv.branchValid b1 hb1 with ⟨v1, hv1, hv1Name, _, h1⟩
    rcases hInv.branchValid b2 hb2 with ⟨v2, hv2, hv2Name, _, h2⟩
    have hSameV : v1 = v2 :=
      uniqueKeys_unique_elem (·.name) cat.volumes hInv.volUnique hv1 hv2
        (hv1Name.trans (hVol.trans hv2Name.symm))
    subst hSameV
    have hL1 := (h1 hM1).2.1
    have hL2 := (h2 hM2).2.1
    rw [hL1] at hL2
    injection hL2
  · intro v hv b hb actor hBvol hBint hVid hAid
    rcases hInv.branchValid b hb with ⟨vb, hvb, hvbName, _, hvbMaint⟩
    have hSameV : v = vb :=
      uniqueKeys_unique_elem Volume.name cat.volumes hInv.volUnique hv hvb (hBvol.symm.trans hvbName.symm)
    subst hSameV
    have ⟨hEx, hLease, _⟩ := hvbMaint hBint
    have hFind : findVolume cat v.name = some v := by
      unfold findVolume
      cases hF : cat.volumes.find? (fun x => x.name == v.name) with
      | none =>
        exact absurd (List.mem_map_of_mem hv) (find_none_not_mem_map Volume.name cat.volumes v.name hF)
      | some w =>
        have ⟨hwMem, hwName⟩ := find_some_mem_and_key Volume.name cat.volumes v.name w hF
        rw [uniqueKeys_unique_elem Volume.name cat.volumes hInv.volUnique hwMem hv hwName]
    simp [step, stepAcquirePermanent, hVid, hAid, hFind, hEx, hLease]
  · intro v hv baseSnap branchId hEx hLeaseNe
    have hFind : findVolume cat v.name = some v := by
      unfold findVolume
      cases hF : cat.volumes.find? (fun x => x.name == v.name) with
      | none =>
        exact absurd (List.mem_map_of_mem hv) (find_none_not_mem_map Volume.name cat.volumes v.name hF)
      | some w =>
        have ⟨hwMem, hwName⟩ := find_some_mem_and_key Volume.name cat.volumes v.name w hF
        rw [uniqueKeys_unique_elem Volume.name cat.volumes hInv.volUnique hwMem hv hwName]
    simp only [step, stepBranchRw, hFind, hEx]
    split
    · exact ⟨by simp, rfl⟩
    · split
      · exact ⟨by simp, rfl⟩
      · cases findSnapshot cat baseSnap with
        | none => exact ⟨by simp, rfl⟩
        | some snap =>
          dsimp only
          split
          · exact ⟨by simp, rfl⟩
          · have hBne : (v.lease != .none) = true := bne_iff_ne.mpr hLeaseNe
            simp [hBne]

/-- Crash-recovery safety (§4 Invariant #4): `cleanupUncommitted` always succeeds, drops every
    uncommitted branch, releases every stale lease, preserves `ExclusivityInvariant`, keeps every
    volume's `head` and `mode` intact, and retains every conflict snapshot. -/
theorem cleanup_preserves_heads_and_exclusivity (cat : Catalog)
    (hInv : ExclusivityInvariant cat) :
    let res := step cat .cleanupUncommitted
    res.1 = .ok ∧
    ExclusivityInvariant res.2 ∧
    res.2.branches = [] ∧
    (∀ v ∈ res.2.volumes, v.lease = .none) ∧
    (∀ v ∈ cat.volumes, ∃ v' ∈ res.2.volumes,
      v'.name = v.name ∧ v'.head = v.head ∧ v'.mode = v.mode) ∧
    (∀ s ∈ cat.snapshots, s.retainedConflict = true → s ∈ res.2.snapshots) := by
  refine ⟨rfl, stepCleanupUncommitted_preserves cat hInv, rfl, ?_, ?_, ?_⟩
  · intro w hw
    rcases List.mem_map.mp hw with ⟨v, _, rfl⟩
    rfl
  · intro v hv
    exact ⟨{ v with lease := .none }, List.mem_map.mpr ⟨v, hv, rfl⟩, rfl, rfl, rfl⟩
  · intro s hs hRet
    exact cleanupSnaps_preserves_retained cat cat.branches cat.snapshots hInv.snapUnique s hs hRet

/-- Atomic CAS conflict rejection: whenever a volume's current `head`
    has diverged from `expectedBase`, `casHead` rejects the commit with `errCasConflict`, leaves
    the volume's `head` unchanged, and retains `newSnap` in `snapshots` marked `retainedConflict = true`. -/
theorem cas_rejects_divergent_head
    (cat : Catalog) (v : Volume) (snap : Snapshot) (expectedBase : String)
    (hInv : ExclusivityInvariant cat)
    (hv : v ∈ cat.volumes) (hs : snap ∈ cat.snapshots)
    (hSnapVol : snap.volume = v.name)
    (hValidIds : isValidId v.name = true ∧ isValidId expectedBase = true ∧ isValidId snap.id = true)
    (hCasOk : validateCasCommit v expectedBase (findBranchBySealedSnap cat snap.id) = .ok)
    (hDiverged : v.head ≠ expectedBase) :
    let res := step cat (.casHead v.name expectedBase snap.id)
    res.1 = .errCasConflict ∧
    v ∈ res.2.volumes ∧
    ∃ s' ∈ res.2.snapshots, s'.id = snap.id ∧ s'.retainedConflict = true := by
  have hFindV : findVolume cat v.name = some v := by
    unfold findVolume
    cases hF : cat.volumes.find? (fun x => x.name == v.name) with
    | none =>
      exact absurd (List.mem_map_of_mem hv) (find_none_not_mem_map (·.name) cat.volumes v.name hF)
    | some w =>
      have ⟨hwMem, hwName⟩ := find_some_mem_and_key (·.name) cat.volumes v.name w hF
      rw [uniqueKeys_unique_elem (·.name) cat.volumes hInv.volUnique hwMem hv hwName]
  have hFindS : findSnapshot cat snap.id = some snap := by
    unfold findSnapshot
    cases hF : cat.snapshots.find? (fun x => x.id == snap.id) with
    | none =>
      exact absurd (List.mem_map_of_mem hs) (find_none_not_mem_map (·.id) cat.snapshots snap.id hF)
    | some w =>
      have ⟨hwMem, hwId⟩ := find_some_mem_and_key (·.id) cat.snapshots snap.id w hF
      rw [uniqueKeys_unique_elem (·.id) cat.snapshots hInv.snapUnique hwMem hs hwId]
  have hSnapVolBne : (snap.volume != v.name) = false := by
    simp [hSnapVol]
  have hDivBne : (v.head != expectedBase) = true := bne_iff_ne.mpr hDiverged
  simp only [step, stepCasHead, hValidIds.1, hValidIds.2.1, hValidIds.2.2,
    Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte,
    hFindV, hFindS, hSnapVolBne, hCasOk, hDivBne]
  refine ⟨trivial, hv, ?_⟩
  exact ⟨{ snap with retainedConflict := true, tainted := snap.tainted || match findBranchBySealedSnap cat snap.id with | some b => b.tainted | none => false },
    (mem_updateSnapshot_iff _ _ _ _).mpr ⟨snap, hs, by simp⟩, rfl, rfl⟩

end Alembic.StateMachine
