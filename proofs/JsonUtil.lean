/-
  Shared strict JSON parsing helpers for Alembic differential checkers
  (`CheckFixture.lean`, `CheckAbBoot.lean`, `CheckStateMachine.lean`).
-/

import Lean.Data.Json

open Lean

namespace Alembic.JsonUtil

def expectObject (j : Json) : Except String (List (String × Json)) :=
  match j with
  | Json.obj kvs => pure kvs.toList
  | _ => throw "expected JSON object"

def checkKnownFields (fields : List (String × Json)) (allowed : List String) : Except String Unit := do
  for (k, _) in fields do
    if !allowed.contains k then
      throw s!"unknown field '{k}'"

def getOptField (fields : List (String × Json)) (name : String) : Option Json :=
  fields.find? (fun p => p.1 == name) |>.map Prod.snd

def getReqField (fields : List (String × Json)) (name : String) : Except String Json :=
  match getOptField fields name with
  | some v => pure v
  | none => throw s!"missing required field '{name}'"

def asString (j : Json) : Except String String :=
  match j with
  | Json.str s => pure s
  | _ => throw "expected string"

def asNat (j : Json) : Except String Nat :=
  match j with
  | Json.num n =>
    if n.exponent == 0 && n.mantissa >= 0 then
      pure n.mantissa.toNat
    else
      throw "expected unsigned integer"
  | _ => throw "expected integer"

def asBool (j : Json) : Except String Bool :=
  match j with
  | Json.bool b => pure b
  | _ => throw "expected boolean"

def asArray (j : Json) : Except String (List Json) :=
  match j with
  | Json.arr xs => pure xs.toList
  | _ => throw "expected array"

end Alembic.JsonUtil
