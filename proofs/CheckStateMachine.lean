/-
  Differential trace runner for `proofs/StateMachine.lean`.

  Reads a JSON trace (or `--batch <array.json>`) of `StateMachine` steps
  (`init_volume`, `acquire_permanent`, `release_permanent`, `branch`, `seal`,
  `cas`, `discard`, `cleanup`), runs `Alembic.StateMachine.runTrace`, and prints
  exact step outcomes plus sorted final volume/snapshot/branch summary.
-/

import Lean.Data.Json
import StateMachine
import JsonUtil

open Lean
open Alembic.StateMachine
open Alembic.JsonUtil

namespace Alembic.CheckStateMachine

private def parseVolumeMode (j : Json) : Except String VolumeMode := do
  match ← asString j with
  | "exclusive" => pure .exclusive
  | "branchable" => pure .branchable
  | s => throw s!"invalid volume mode '{s}'"

private def parseBranchIntent (j : Json) : Except String BranchIntent := do
  match ← asString j with
  | "discard" => pure .discard
  | "commit" => pure .commit
  | "maint" => pure .maint
  | s => throw s!"invalid branch intent '{s}'"

private def parseStep (j : Json) : Except String Step := do
  let fields ← expectObject j
  match ← asString (← getReqField fields "op") with
  | "init_volume" =>
    checkKnownFields fields ["op", "name", "mode"]
    pure (.initVolume (← asString (← getReqField fields "name"))
                      (← parseVolumeMode (← getReqField fields "mode")))
  | "acquire_permanent" =>
    checkKnownFields fields ["op", "vol", "actor"]
    pure (.acquirePermanent (← asString (← getReqField fields "vol"))
                            (← asString (← getReqField fields "actor")))
  | "release_permanent" =>
    checkKnownFields fields ["op", "vol", "actor"]
    pure (.releasePermanent (← asString (← getReqField fields "vol"))
                            (← asString (← getReqField fields "actor")))
  | "branch" =>
    checkKnownFields fields ["op", "vol", "base_snap", "branch_id", "intent", "owner_session"]
    let ownerSession ← match getOptField fields "owner_session" with
      | none => pure none
      | some Json.null => pure none
      | some val => pure (some (← asString val))
    pure (.branchRw (← asString (← getReqField fields "vol"))
                    (← asString (← getReqField fields "base_snap"))
                    (← asString (← getReqField fields "branch_id"))
                    (← parseBranchIntent (← getReqField fields "intent"))
                    ownerSession)
  | "seal" =>
    checkKnownFields fields ["op", "branch_id", "new_snap_id"]
    pure (.sealRo (← asString (← getReqField fields "branch_id"))
                  (← asString (← getReqField fields "new_snap_id")))
  | "cas" =>
    checkKnownFields fields ["op", "vol", "expected_base", "new_snap"]
    pure (.casHead (← asString (← getReqField fields "vol"))
                   (← asString (← getReqField fields "expected_base"))
                   (← asString (← getReqField fields "new_snap")))
  | "discard" =>
    checkKnownFields fields ["op", "branch_id"]
    pure (.discardBranch (← asString (← getReqField fields "branch_id")))
  | "attach" =>
    checkKnownFields fields ["op", "branch_id", "pid"]
    pure (.attachBranch (← asString (← getReqField fields "branch_id"))
                        (← asNat (← getReqField fields "pid")))
  | "detach" =>
    checkKnownFields fields ["op", "branch_id"]
    pure (.detachBranch (← asString (← getReqField fields "branch_id")))
  | "set_tainted" =>
    checkKnownFields fields ["op", "branch_id", "tainted"]
    pure (.setBranchTainted (← asString (← getReqField fields "branch_id"))
                            (← asBool (← getReqField fields "tainted")))
  | "rewind" =>
    checkKnownFields fields ["op", "vol", "snapshot_id"]
    pure (.rewindVolume (← asString (← getReqField fields "vol"))
                        (← asString (← getReqField fields "snapshot_id")))
  | "delete_snapshot" =>
    checkKnownFields fields ["op", "snap_id"]
    pure (.deleteSnapshot (← asString (← getReqField fields "snap_id")))
  | "cleanup" =>
    checkKnownFields fields ["op"]
    pure .cleanupUncommitted
  | other => throw s!"unknown StateMachine op '{other}'"

private def parseTrace (j : Json) : Except String (List Step) := do
  let fields ← expectObject j
  checkKnownFields fields ["steps"]
  let rawSteps ← asArray (← getReqField fields "steps")
  rawSteps.mapM parseStep

private def outcomeStr : StepOutcome → String
  | .ok => "ok"
  | .errInvalidId => "err:invalid_id"
  | .errAlreadyExists => "err:already_exists"
  | .errNotFound => "err:not_found"
  | .errPolicyViolation => "err:policy_violation"
  | .errLeaseConflict => "err:lease_conflict"
  | .errBranchInUse => "err:branch_in_use"
  | .errCasConflict => "err:cas_conflict"

private def modeStr : VolumeMode → String
  | .exclusive => "exclusive"
  | .branchable => "branchable"

private def leaseStr : Lease → String
  | .none => "none"
  | .permanent h => s!"permanent({h})"
  | .maint b => s!"maint({b})"

private def intentStr : BranchIntent → String
  | .discard => "discard"
  | .commit => "commit"
  | .maint => "maint"

private def boolStr : Bool → String
  | true => "true"
  | false => "false"

private def formatCatalog (cat : Catalog) : String :=
  let vols := cat.volumes.toArray.qsort (fun a b => a.name < b.name) |>.toList
  let snaps := cat.snapshots.toArray.qsort (fun a b => a.id < b.id) |>.toList
  let branches := cat.branches.toArray.qsort (fun a b => a.id < b.id) |>.toList
  let volStrs := vols.map (fun v => s!"{v.name}:{modeStr v.mode}:{v.head}:{leaseStr v.lease}")
  let snapStrs := snaps.map (fun s => s!"{s.id}:{s.volume}:{boolStr s.retainedConflict}:{boolStr s.tainted}")
  let brStrs := branches.map (fun b =>
    let sealed := match b.sealedSnap with | some sid => sid | none => "none"
    let pidStr := match b.attachedPid with | some p => toString p | none => "none"
    let ownerStr := match b.ownerSession with | some o => o | none => "none"
    s!"{b.id}:{b.volume}:{intentStr b.intent}:{boolStr b.frozen}:{sealed}:{boolStr b.tainted}:{pidStr}:{ownerStr}")
  s!"vols=[{String.intercalate "," volStrs}] " ++
  s!"snaps=[{String.intercalate "," snapStrs}] " ++
  s!"branches=[{String.intercalate "," brStrs}]"

def evalSingle (j : Json) : Except String String := do
  let steps ← parseTrace j
  let (outs, finalCat) := runTrace Catalog.empty steps
  let outStrs := outs.map outcomeStr
  pure s!"steps=[{String.intercalate "," outStrs}] {formatCatalog finalCat}"

def evalBatch (j : Json) : Except String (List String) := do
  let items ← asArray j
  items.mapM evalSingle

end Alembic.CheckStateMachine

def main (args : List String) : IO UInt32 := do
  match args with
  | [path] =>
    let raw ← IO.FS.readFile path
    match Json.parse raw >>= Alembic.CheckStateMachine.evalSingle with
    | .error err =>
      IO.eprintln s!"ERROR: {err}"
      return 2
    | .ok line =>
      IO.println line
      return 0
  | ["--batch", path] =>
    let raw ← IO.FS.readFile path
    match Json.parse raw >>= Alembic.CheckStateMachine.evalBatch with
    | .error err =>
      IO.eprintln s!"ERROR: {err}"
      return 2
    | .ok lines =>
      for line in lines do
        IO.println line
      return 0
  | _ =>
    IO.eprintln "Usage: lean --run proofs/CheckStateMachine.lean [--batch] <trace.json>"
    return 2
