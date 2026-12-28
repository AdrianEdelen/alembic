/-
  Differential trace runner for `proofs/AbBoot.lean`.

  Reads a JSON trace (or `--batch <array.json>`) of `AbBoot` steps
  (`init`, `stage`, `select`, `confirm`), runs `Alembic.AbBoot`, and prints
  exact step outcomes and final state summary for Rust == Lean verification.
-/

import Lean.Data.Json
import AbBoot
import JsonUtil

open Lean
open Alembic.AbBoot
open Alembic.JsonUtil

namespace Alembic.CheckAbBoot

private inductive TraceStep where
  | init (slot : Slot) (gen : GenerationMeta)
  | stage (gen : GenerationMeta) (tries : Nat)
  | select
  | confirm (slot : Slot)
  | rollbackPending
  deriving Repr

private def parseSlot (j : Json) : Except String Slot := do
  match ← asString j with
  | "a" => pure .a
  | "b" => pure .b
  | s => throw s!"invalid slot '{s}'"

private def parseGen (j : Json) : Except String GenerationMeta := do
  let fields ← expectObject j
  let sv ← match getOptField fields "security_version" with
    | some v => asNat v
    | none => pure 0
  pure { id := ← asString (← getReqField fields "id")
         imageSha256 := ← asString (← getReqField fields "image_sha256")
         version := ← asNat (← getReqField fields "version")
         securityVersion := sv }

private def parseStep (j : Json) : Except String TraceStep := do
  let fields ← expectObject j
  match ← asString (← getReqField fields "op") with
  | "init" =>
    pure (.init (← parseSlot (← getReqField fields "slot"))
                (← parseGen (← getReqField fields "generation")))
  | "stage" =>
    pure (.stage (← parseGen (← getReqField fields "generation"))
                 (← asNat (← getReqField fields "tries")))
  | "select" => pure .select
  | "confirm" => pure (.confirm (← parseSlot (← getReqField fields "slot")))
  | "rollback_pending" => pure .rollbackPending
  | other => throw s!"unknown AbBoot op '{other}'"

private def parseTrace (j : Json) : Except String (List TraceStep) := do
  let fields ← expectObject j
  let rawSteps ← asArray (← getReqField fields "steps")
  rawSteps.mapM parseStep

private def isAsciiAlphaNum (b : UInt8) : Bool :=
  (48 <= b && b <= 57) || (65 <= b && b <= 90) || (97 <= b && b <= 122)

private def isGenIdByte (b : UInt8) : Bool :=
  isAsciiAlphaNum b || b == 95 || b == 45 || b == 46 -- '_', '-', '.'

private def isAsciiHexByte (b : UInt8) : Bool :=
  (48 <= b && b <= 57) || (65 <= b && b <= 70) || (97 <= b && b <= 102)

private def hasDotDot : List UInt8 → Bool
  | 46 :: 46 :: _ => true
  | _ :: rest => hasDotDot rest
  | [] => false

private def isValidGen (g : GenerationMeta) : Bool :=
  let idBytes := g.id.toUTF8.toList
  let okId :=
    match idBytes with
    | [] => false
    | first :: _ =>
      idBytes.length <= 64 &&
      isAsciiAlphaNum first &&
      !hasDotDot idBytes &&
      idBytes.all isGenIdByte
  let shaBytes := g.imageSha256.toUTF8.toList
  let okSha := shaBytes.length == 64 && shaBytes.all isAsciiHexByte
  okId && okSha

private def initBootState (slot : Slot) (g : GenerationMeta) : BootState :=
  match slot with
  | .a => { activeSlot := .a, genA := some g, genB := none, minSecurityVersion := g.securityVersion }
  | .b => { activeSlot := .b, genA := none, genB := some g, minSecurityVersion := g.securityVersion }

private def slotStr : Slot → String
  | .a => "a"
  | .b => "b"

private def optSlotStr : Option Slot → String
  | none => "none"
  | some s => slotStr s

private def optGenStr : Option GenerationMeta → String
  | none => "none"
  | some g => s!"{g.id}@{g.version}"

private def formatDecision : BootDecision → String
  | .confirmed sl g => s!"confirmed:{slotStr sl}:{g.id}:{g.version}"
  | .trial sl g => s!"trial:{slotStr sl}:{g.id}:{g.version}"
  | .rolledBack sl g failed => s!"rolled_back:{slotStr sl}:{g.id}:{g.version}:{slotStr failed}"

private def formatState : Option BootState → String
  | none => "uninitialized"
  | some s =>
    s!"active={slotStr s.activeSlot} gen_a={optGenStr s.genA} gen_b={optGenStr s.genB} " ++
    s!"pending={optSlotStr s.pendingSlot} tries={s.remainingTries} last_rb={optSlotStr s.lastRollbackFrom} " ++
    s!"min_sv={s.minSecurityVersion}"

private def runTraceSteps (steps : List TraceStep) : String :=
  let (outcomesRev, finalState) := steps.foldl (fun (acc, cur) st =>
    match st with
    | .init slot gen =>
      if isValidGen gen then
        ("ok" :: acc, some (initBootState slot gen))
      else
        ("err" :: acc, cur)
    | .stage gen tries =>
      match cur with
      | some s =>
        if isValidGen gen then
          match stageUpdate s gen tries with
          | some s' => ("ok" :: acc, some s')
          | none => ("err" :: acc, cur)
        else
          ("err" :: acc, cur)
      | none => ("err" :: acc, cur)
    | .select =>
      match cur with
      | some s =>
        match selectBoot s with
        | some (s', dec) => (formatDecision dec :: acc, some s')
        | none => ("err" :: acc, cur)
      | none => ("err" :: acc, cur)
    | .confirm slot =>
      match cur with
      | some s =>
        match confirmBoot s slot with
        | some s' => ("ok" :: acc, some s')
        | none => ("err" :: acc, cur)
      | none => ("err" :: acc, cur)
    | .rollbackPending =>
      match cur with
      | some s =>
        match rollbackPending s with
        | some (s', dec) => (formatDecision dec :: acc, some s')
        | none => ("err" :: acc, cur)
      | none => ("err" :: acc, cur)
  ) ([], none)
  let outcomes := outcomesRev.reverse
  s!"steps=[{String.intercalate "," outcomes}] state=[{formatState finalState}]"

def evalSingle (j : Json) : Except String String := do
  let steps ← parseTrace j
  pure (runTraceSteps steps)

def evalBatch (j : Json) : Except String (List String) := do
  let items ← asArray j
  items.mapM evalSingle

end Alembic.CheckAbBoot

def main (args : List String) : IO UInt32 := do
  match args with
  | [path] =>
    let raw ← IO.FS.readFile path
    match Json.parse raw >>= Alembic.CheckAbBoot.evalSingle with
    | .error err =>
      IO.eprintln s!"ERROR: {err}"
      return 2
    | .ok line =>
      IO.println line
      return 0
  | ["--batch", path] =>
    let raw ← IO.FS.readFile path
    match Json.parse raw >>= Alembic.CheckAbBoot.evalBatch with
    | .error err =>
      IO.eprintln s!"ERROR: {err}"
      return 2
    | .ok lines =>
      for line in lines do
        IO.println line
      return 0
  | _ =>
    IO.eprintln "Usage: lean --run proofs/CheckAbBoot.lean [--batch] <trace.json>"
    return 2
