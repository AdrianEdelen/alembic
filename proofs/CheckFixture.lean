/-
  Differential fixture runner for `proofs/Gatekeeper.lean`.

  Reads a JSON fixture, computes canonical JSON + SHA-256 `spec_hash` (FIPS 180-4)
  in pure Lean 4, runs `Alembic.Gatekeeper.admitWorkspace`, and prints:
    `ADMIT spec_hash=<hex>` or `DENY spec_hash=<hex>`.
-/

import Lean.Data.Json
import Gatekeeper
import JsonUtil

open Lean
open Alembic.Gatekeeper
open Alembic.JsonUtil

namespace Alembic.CheckFixture

-- Pure FIPS 180-4 SHA-256 (standard `UInt32` implementation)

private def sha256K : Array UInt32 := #[
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

private def rotr32 (x : UInt32) (n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

private def padSha256 (input : ByteArray) : ByteArray :=
  let bitLen : UInt64 := input.size.toUInt64 * 8
  let withOne := input.push 0x80
  let rem := withOne.size % 64
  let zeroPad := if rem <= 56 then 56 - rem else 120 - rem
  let padded := Id.run do
    let mut b := withOne
    for _ in [:zeroPad] do
      b := b.push 0x00
    for i in [:8] do
      let shift : UInt64 := ((7 - i) * 8).toUInt64
      b := b.push ((bitLen >>> shift).toUInt8)
    return b
  padded

private def hexDigit (n : UInt8) : Char :=
  let v := n.toNat
  if v < 10 then Char.ofNat (48 + v) else Char.ofNat (87 + v)

private def u32ToHex (x : UInt32) : String :=
  Id.run do
    let mut chars : List Char := []
    for i in [:8] do
      let shift : UInt32 := ((7 - i) * 4).toUInt32
      let nib : UInt8 := ((x >>> shift) &&& 0xf).toUInt8
      chars := chars ++ [hexDigit nib]
    return String.ofList chars

def sha256Hex (s : String) : String :=
  let padded := padSha256 s.toUTF8
  let numBlocks := padded.size / 64
  Id.run do
    let mut h0 : UInt32 := 0x6a09e667
    let mut h1 : UInt32 := 0xbb67ae85
    let mut h2 : UInt32 := 0x3c6ef372
    let mut h3 : UInt32 := 0xa54ff53a
    let mut h4 : UInt32 := 0x510e527f
    let mut h5 : UInt32 := 0x9b05688c
    let mut h6 : UInt32 := 0x1f83d9ab
    let mut h7 : UInt32 := 0x5be0cd19

    for blk in [:numBlocks] do
      let base := blk * 64
      let mut w : Array UInt32 := Array.replicate 64 0
      for i in [:16] do
        let off := base + i * 4
        let b0 := (padded.get! off).toUInt32
        let b1 := (padded.get! (off + 1)).toUInt32
        let b2 := (padded.get! (off + 2)).toUInt32
        let b3 := (padded.get! (off + 3)).toUInt32
        w := w.set! i ((b0 <<< 24) ||| (b1 <<< 16) ||| (b2 <<< 8) ||| b3)
      for i in [16:64] do
        let w15 := w[i - 15]!
        let w2 := w[i - 2]!
        let s0 := (rotr32 w15 7) ^^^ (rotr32 w15 18) ^^^ (w15 >>> 3)
        let s1 := (rotr32 w2 17) ^^^ (rotr32 w2 19) ^^^ (w2 >>> 10)
        w := w.set! i (w[i - 16]! + s0 + w[i - 7]! + s1)

      let mut a := h0
      let mut b := h1
      let mut c := h2
      let mut d := h3
      let mut e := h4
      let mut f := h5
      let mut g := h6
      let mut h := h7

      for i in [:64] do
        let s1 := (rotr32 e 6) ^^^ (rotr32 e 11) ^^^ (rotr32 e 25)
        let ch := (e &&& f) ^^^ ((~~~e) &&& g)
        let temp1 := h + s1 + ch + sha256K[i]! + w[i]!
        let s0 := (rotr32 a 2) ^^^ (rotr32 a 13) ^^^ (rotr32 a 22)
        let maj := (a &&& b) ^^^ (a &&& c) ^^^ (b &&& c)
        let temp2 := s0 + maj
        h := g
        g := f
        f := e
        e := d + temp1
        d := c
        c := b
        b := a
        a := temp1 + temp2

      h0 := h0 + a
      h1 := h1 + b
      h2 := h2 + c
      h3 := h3 + d
      h4 := h4 + e
      h5 := h5 + f
      h6 := h6 + g
      h7 := h7 + h

    return u32ToHex h0 ++ u32ToHex h1 ++ u32ToHex h2 ++ u32ToHex h3 ++
           u32ToHex h4 ++ u32ToHex h5 ++ u32ToHex h6 ++ u32ToHex h7

-- Strict JSON Parsing (matching Rust `#[serde(deny_unknown_fields)]`)

private def asOptString (j : Json) : Except String (Option String) :=
  match j with
  | Json.null => pure none
  | Json.str s => pure (some s)
  | _ => throw "expected string or null"

private def parseVolumeMode (j : Json) : Except String VolumeMode := do
  match ← asString j with
  | "exclusive" => pure .exclusive
  | "branchable" => pure .branchable
  | s => throw s!"invalid volume mode '{s}'"

private def parseMountIntent (j : Json) : Except String MountIntent := do
  match ← asString j with
  | "ro" => pure .ro
  | "fork_discard" => pure .forkDiscard
  | "output" => pure .output
  | "branch_commit" => pure .branchCommit
  | "exclusive_maintenance" => pure .exclusiveMaintenance
  | s => throw s!"invalid mount intent '{s}'"

private def parseSensitivity (j : Json) : Except String Sensitivity := do
  match ← asString j with
  | "public" => pure .pub
  | "sensitive" => pure .sensitive
  | s => throw s!"invalid sensitivity '{s}'"

private def parseIntegrity (j : Json) : Except String Integrity := do
  match ← asString j with
  | "trusted" => pure .trusted
  | "untrusted" => pure .untrusted
  | s => throw s!"invalid integrity '{s}'"

private def parseEgressClass (j : Json) : Except String EgressClass := do
  let fields ← expectObject j
  checkKnownFields fields ["kind", "policy_id"]
  let kind ← asString (← getReqField fields "kind")
  let pidOpt ← match getOptField fields "policy_id" with
    | some v => asOptString v
    | none => pure none
  match kind, pidOpt with
  | "none", none => pure .none
  | "unrestricted", none => pure .unrestricted
  | "restricted", some pid =>
    if pid.isEmpty then throw "restricted egress requires non-empty policy_id"
    else pure (.restricted pid)
  | "restricted", none => throw "restricted egress requires policy_id"
  | _, some _ => throw "policy_id is only allowed for restricted egress"
  | other, _ => throw s!"unknown egress kind '{other}'"

private def parseVolumeSpec (j : Json) : Except String VolumeSpec := do
  let fields ← expectObject j
  checkKnownFields fields ["id", "mode", "sensitivity", "integrity"]
  let id ← asString (← getReqField fields "id")
  let mode ← match getOptField fields "mode" with
    | some v => parseVolumeMode v
    | none => pure .exclusive
  let sens ← match getOptField fields "sensitivity" with
    | some v => parseSensitivity v
    | none => pure .sensitive
  let integ ← match getOptField fields "integrity" with
    | some v => parseIntegrity v
    | none => pure .trusted
  pure { id := id, mode := mode, sensitivity := sens, integrity := integ }

private def parseSecretSpec (j : Json) : Except String SecretSpec := do
  let fields ← expectObject j
  checkKnownFields fields ["id"]
  pure { id := ← asString (← getReqField fields "id") }

private def parseMountSpec (j : Json) : Except String MountSpec := do
  let fields ← expectObject j
  checkKnownFields fields ["volume_id", "intent", "branch_id"]
  let volumeId ← asString (← getReqField fields "volume_id")
  let intent ← parseMountIntent (← getReqField fields "intent")
  let branchId ← match getOptField fields "branch_id" with
    | some v => asOptString v
    | none => pure none
  pure { volumeId := volumeId, intent := intent, branchId := branchId }

private def parsePipeSpec (j : Json) : Except String PipeSpec := do
  let fields ← expectObject j
  checkKnownFields fields ["from", "to"]
  pure { fromActor := ← asString (← getReqField fields "from")
         toActor := ← asString (← getReqField fields "to") }

private def parseServiceSpec (j : Json) : Except String ServiceSpec := do
  let fields ← expectObject j
  checkKnownFields fields ["id", "integrity", "has_ingress", "egress", "mounts", "secrets"]
  let id ← asString (← getReqField fields "id")
  let integrity ← match getOptField fields "integrity" with
    | some v => parseIntegrity v
    | none => pure .trusted
  let hasIngress ← match getOptField fields "has_ingress" with
    | some v => asBool v
    | none => pure false
  let egress ← match getOptField fields "egress" with
    | some v => parseEgressClass v
    | none => pure .none
  let mounts ← match getOptField fields "mounts" with
    | some v => (← asArray v).mapM parseMountSpec
    | none => pure []
  let secrets ← match getOptField fields "secrets" with
    | some v => (← asArray v).mapM asString
    | none => pure []
  pure { id := id, integrity := integrity, hasIngress := hasIngress,
         egress := egress, mounts := mounts, secrets := secrets }

private def parseLeaseKind (j : Json) : Except String LeaseKind := do
  match ← asString j with
  | "permanent" => pure .permanent
  | "maint" => pure .maint
  | "branch" => pure .branch
  | s => throw s!"invalid lease kind '{s}'"

private def parseActiveLease (j : Json) : Except String ActiveLease := do
  let fields ← expectObject j
  checkKnownFields fields ["volume_id", "holder", "kind", "branch_id"]
  let volumeId ← asString (← getReqField fields "volume_id")
  let holder ← asString (← getReqField fields "holder")
  let kind ← parseLeaseKind (← getReqField fields "kind")
  let branchId ← match getOptField fields "branch_id" with
    | some v => asOptString v
    | none => pure none
  pure { volumeId := volumeId, holder := holder, kind := kind, branchId := branchId }

private def parseOverrideGrant (j : Json) : Except String OverrideGrant := do
  let fields ← expectObject j
  checkKnownFields fields
    ["spec_hash", "target_egress", "expires_at", "reason", "principal",
     "signer_pubkey_hex", "signature_hex"]
  let signerPubkeyHex ← match getOptField fields "signer_pubkey_hex" with
    | some v => asString v
    | none => pure ""
  let signatureHex ← match getOptField fields "signature_hex" with
    | some v => asString v
    | none => pure ""
  pure { specHash := ← asString (← getReqField fields "spec_hash")
         targetEgress := ← parseEgressClass (← getReqField fields "target_egress")
         expiresAt := ← asNat (← getReqField fields "expires_at")
         reason := ← asString (← getReqField fields "reason")
         principal := ← asString (← getReqField fields "principal")
         signerPubkeyHex := signerPubkeyHex
         signatureHex := signatureHex }

private def parseWorkspaceReq (j : Json) : Except String WorkspaceReq := do
  let fields ← expectObject j
  checkKnownFields fields ["id", "integrity", "egress", "mounts", "secrets"]
  let id ← asString (← getReqField fields "id")
  let integrity ← match getOptField fields "integrity" with
    | some v => parseIntegrity v
    | none => pure .trusted
  let egress ← match getOptField fields "egress" with
    | some v => parseEgressClass v
    | none => pure .none
  let mounts ← match getOptField fields "mounts" with
    | some v => (← asArray v).mapM parseMountSpec
    | none => pure []
  let secrets ← match getOptField fields "secrets" with
    | some v => (← asArray v).mapM asString
    | none => pure []
  pure { id := id, integrity := integrity, egress := egress, mounts := mounts, secrets := secrets }

private def parseSessionGrant (j : Json) : Except String SessionGrant := do
  let fields ← expectObject j
  checkKnownFields fields
    ["session_id", "allowed_egress_policy", "attached_volumes",
     "allowed_secrets", "is_worker", "expires_at"]
  let allowedEgressPolicy ← match getOptField fields "allowed_egress_policy" with
    | some v => asOptString v
    | none => pure none
  let attachedVolumes ← match getOptField fields "attached_volumes" with
    | some v => (← asArray v).mapM asString
    | none => pure []
  let allowedSecrets ← match getOptField fields "allowed_secrets" with
    | some v => (← asArray v).mapM asString
    | none => pure []
  let isWorker ← match getOptField fields "is_worker" with
    | some v => asBool v
    | none => pure false
  pure { sessionId := ← asString (← getReqField fields "session_id")
         allowedEgressPolicy := allowedEgressPolicy
         attachedVolumes := attachedVolumes
         allowedSecrets := allowedSecrets
         isWorker := isWorker
         expiresAt := ← asNat (← getReqField fields "expires_at") }

def parseSystemSpec (j : Json) : Except String SystemSpec := do
  let fields ← expectObject j
  checkKnownFields fields
    ["volumes", "secrets", "services", "pipes", "active_leases",
     "allowed_restricted_tainted_policies", "workspace", "now_epoch_s",
     "override_grant", "session_grant"]
  let volumes ← match getOptField fields "volumes" with
    | some v => (← asArray v).mapM parseVolumeSpec
    | none => pure []
  let secrets ← match getOptField fields "secrets" with
    | some v => (← asArray v).mapM parseSecretSpec
    | none => pure []
  let services ← match getOptField fields "services" with
    | some v => (← asArray v).mapM parseServiceSpec
    | none => pure []
  let pipes ← match getOptField fields "pipes" with
    | some v => (← asArray v).mapM parsePipeSpec
    | none => pure []
  let activeLeases ← match getOptField fields "active_leases" with
    | some v => (← asArray v).mapM parseActiveLease
    | none => pure []
  let allowed ← match getOptField fields "allowed_restricted_tainted_policies" with
    | some v => (← asArray v).mapM asString
    | none => pure []
  let workspace ← parseWorkspaceReq (← getReqField fields "workspace")
  let nowEpochS ← match getOptField fields "now_epoch_s" with
    | some v => asNat v
    | none => pure 0
  let overrideGrant ← match getOptField fields "override_grant" with
    | some Json.null | none => pure none
    | some v => some <$> parseOverrideGrant v
  let sessionGrant ← match getOptField fields "session_grant" with
    | some Json.null | none => pure none
    | some v => some <$> parseSessionGrant v
  pure { volumes := volumes, secrets := secrets, services := services, pipes := pipes,
         activeLeases := activeLeases, allowedRestrictedTaintedPolicies := allowed,
         workspace := workspace, nowEpochS := nowEpochS, overrideGrant := overrideGrant,
         sessionGrant := sessionGrant }

-- Deterministic Canonical JSON Serializer (matching Rust `HashableTopology`)

private def volumeModeStr : VolumeMode → String
  | .exclusive => "exclusive"
  | .branchable => "branchable"

private def mountIntentStr : MountIntent → String
  | .ro => "ro"
  | .forkDiscard => "fork_discard"
  | .output => "output"
  | .branchCommit => "branch_commit"
  | .exclusiveMaintenance => "exclusive_maintenance"

private def sensitivityStr : Sensitivity → String
  | .pub => "public"
  | .sensitive => "sensitive"

private def integrityStr : Integrity → String
  | .trusted => "trusted"
  | .untrusted => "untrusted"

private def optStrJson : Option String → Json
  | none => Json.null
  | some s => Json.str s

private def egressJson : EgressClass → Json
  | .none => Json.mkObj [("kind", Json.str "none")]
  | .unrestricted => Json.mkObj [("kind", Json.str "unrestricted")]
  | .restricted pid => Json.mkObj [("kind", Json.str "restricted"), ("policy_id", Json.str pid)]

private def mountJson (m : MountSpec) : Json :=
  Json.mkObj [
    ("branch_id", optStrJson m.branchId),
    ("intent", Json.str (mountIntentStr m.intent)),
    ("volume_id", Json.str m.volumeId)
  ]

private def volumeJson (v : VolumeSpec) : Json :=
  Json.mkObj [
    ("id", Json.str v.id),
    ("integrity", Json.str (integrityStr v.integrity)),
    ("mode", Json.str (volumeModeStr v.mode)),
    ("sensitivity", Json.str (sensitivityStr v.sensitivity))
  ]

private def secretJson (s : SecretSpec) : Json :=
  Json.mkObj [("id", Json.str s.id)]

private def pipeJson (p : PipeSpec) : Json :=
  Json.mkObj [("from", Json.str p.fromActor), ("to", Json.str p.toActor)]

private def serviceJson (s : ServiceSpec) : Json :=
  Json.mkObj [
    ("egress", egressJson s.egress),
    ("has_ingress", Json.bool s.hasIngress),
    ("id", Json.str s.id),
    ("integrity", Json.str (integrityStr s.integrity)),
    ("mounts", Json.arr (s.mounts.map mountJson).toArray),
    ("secrets", Json.arr (s.secrets.map Json.str).toArray)
  ]

private def workspaceJson (w : WorkspaceReq) : Json :=
  Json.mkObj [
    ("egress", egressJson w.egress),
    ("id", Json.str w.id),
    ("integrity", Json.str (integrityStr w.integrity)),
    ("mounts", Json.arr (w.mounts.map mountJson).toArray),
    ("secrets", Json.arr (w.secrets.map Json.str).toArray)
  ]

private def topologyJson (spec : SystemSpec) : Json :=
  Json.mkObj [
    ("allowed_restricted_tainted_policies",
      Json.arr (spec.allowedRestrictedTaintedPolicies.map Json.str).toArray),
    ("pipes", Json.arr (spec.pipes.map pipeJson).toArray),
    ("secrets", Json.arr (spec.secrets.map secretJson).toArray),
    ("services", Json.arr (spec.services.map serviceJson).toArray),
    ("volumes", Json.arr (spec.volumes.map volumeJson).toArray),
    ("workspace", workspaceJson spec.workspace)
  ]

/-- Render JSON with sorted object keys and zero whitespace (matching `serde_json::to_string`). -/
partial def renderCanonical : Json → String
  | Json.null => "null"
  | Json.bool true => "true"
  | Json.bool false => "false"
  | Json.num n => toString n
  | Json.str s => Json.compress (Json.str s)
  | Json.arr xs =>
    "[" ++ String.intercalate "," (xs.toList.map renderCanonical) ++ "]"
  | Json.obj kvs =>
    let sorted := kvs.toList.toArray.qsort (fun a b => a.1 < b.1) |>.toList
    let pairs := sorted.map (fun (k, v) => Json.compress (Json.str k) ++ ":" ++ renderCanonical v)
    "{" ++ String.intercalate "," pairs ++ "}"

def computeSpecHash (spec : SystemSpec) : String :=
  sha256Hex (renderCanonical (topologyJson spec))

def evalSpecJson (overrideSigValid : Bool := false) (j : Json) : Except String String := do
  let spec ← parseSystemSpec j
  let hash := computeSpecHash spec
  let verdict :=
    if Alembic.Gatekeeper.admitWorkspace spec hash overrideSigValid then "ADMIT" else "DENY"
  pure s!"{verdict} spec_hash={hash}"

def evalBatchJson (j : Json) : Except String (List String) := do
  let items ← asArray j
  items.mapM (evalSpecJson false)

def evalOracleEntryJson (j : Json) : Except String String := do
  let fields ← expectObject j
  checkKnownFields fields ["spec", "override_sig_valid"]
  let specJson ← getReqField fields "spec"
  let sigValid ← asBool (← getReqField fields "override_sig_valid")
  evalSpecJson sigValid specJson

def evalOracleBatchJson (j : Json) : Except String (List String) := do
  let items ← asArray j
  items.mapM evalOracleEntryJson

private def parseVolumeTaintInfo (j : Json) : Except String VolumeTaintInfo := do
  let fields ← expectObject j
  checkKnownFields fields ["id", "sensitive", "untrusted"]
  pure
    { id := ← asString (← getReqField fields "id")
      sensitive := ← asBool (← getReqField fields "sensitive")
      untrusted := ← asBool (← getReqField fields "untrusted") }

private def evalPlannerTaintEntry (j : Json) : Except String String := do
  let fields ← expectObject j
  checkKnownFields fields ["kind", "egress", "vols", "dry_run", "steps"]
  match ← asString (← getReqField fields "kind") with
  | "agent_start" =>
    let egress ← parseEgressClass (← getReqField fields "egress")
    let vols ← (← asArray (← getReqField fields "vols")).mapM parseVolumeTaintInfo
    pure (if checkAgentSessionStart egress vols then "ok" else "deny")
  | "session" =>
    let rawSteps ← asArray (← getReqField fields "steps")
    let mut st : PlannerTaintState := {}
    let mut outs : List String := []
    for sj in rawSteps do
      let sf ← expectObject sj
      match ← asString (← getReqField sf "op") with
      | "check_vol" =>
        let vol ← parseVolumeTaintInfo (← getReqField sf "vol")
        outs := (if checkPlannerVolumeRead st vol then "ok" else "deny") :: outs
      | "check_ws" =>
        let egress ← parseEgressClass (← getReqField sf "egress")
        let vols ← (← asArray (← getReqField sf "vols")).mapM parseVolumeTaintInfo
        let dry ← asBool (← getReqField sf "dry_run")
        outs := (if checkPlannerWorkspaceTaint st egress vols dry then "ok" else "deny") :: outs
      | "record" =>
        let sens ← (← asArray (← getReqField sf "sens_vols")).mapM asString
        let untr ← asBool (← getReqField sf "untrusted")
        st := recordPlannerTaint st sens untr
        outs := "ok" :: outs
      | other => throw s!"unknown planner taint op '{other}'"
    let sensStr := st.sensitiveVolumesRead.toArray.qsort (· < ·) |>.toList
    let rS := if st.readSensitive then "true" else "false"
    let rU := if st.readUntrusted then "true" else "false"
    pure s!"outs=[{String.intercalate "," outs.reverse}] rs={rS} ru={rU} vols=[{String.intercalate "," sensStr}]"
  | other => throw s!"unknown planner taint entry kind '{other}'"

def evalPlannerTaintBatchJson (j : Json) : Except String (List String) := do
  let items ← asArray j
  items.mapM evalPlannerTaintEntry

end Alembic.CheckFixture

def main (args : List String) : IO UInt32 := do
  match args with
  | [path] =>
    let raw ← IO.FS.readFile path
    match Json.parse raw >>= Alembic.CheckFixture.evalSpecJson false with
    | .error err =>
      IO.eprintln s!"ERROR: {err}"
      return 2
    | .ok line =>
      IO.println line
      return 0
  | ["--override-sig-valid", path] =>
    let raw ← IO.FS.readFile path
    match Json.parse raw >>= Alembic.CheckFixture.evalSpecJson true with
    | .error err =>
      IO.eprintln s!"ERROR: {err}"
      return 2
    | .ok line =>
      IO.println line
      return 0
  | ["--batch", path] =>
    let raw ← IO.FS.readFile path
    match Json.parse raw >>= Alembic.CheckFixture.evalBatchJson with
    | .error err =>
      IO.eprintln s!"ERROR: {err}"
      return 2
    | .ok lines =>
      for line in lines do
        IO.println line
      return 0
  | ["--batch-oracle", path] =>
    let raw ← IO.FS.readFile path
    match Json.parse raw >>= Alembic.CheckFixture.evalOracleBatchJson with
    | .error err =>
      IO.eprintln s!"ERROR: {err}"
      return 2
    | .ok lines =>
      for line in lines do
        IO.println line
      return 0
  | ["--planner-taint", path] =>
    let raw ← IO.FS.readFile path
    match Json.parse raw >>= Alembic.CheckFixture.evalPlannerTaintBatchJson with
    | .error err =>
      IO.eprintln s!"ERROR: {err}"
      return 2
    | .ok lines =>
      for line in lines do
        IO.println line
      return 0
  | _ =>
    IO.eprintln "Usage: lean --run proofs/CheckFixture.lean [--override-sig-valid|--batch|--batch-oracle|--planner-taint] <fixture.json>"
    return 2
