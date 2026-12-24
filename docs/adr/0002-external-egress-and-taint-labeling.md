# ADR-0002: External Egress & Taint Labeling

- **Status:** Accepted
- **Resolves:** `functional-os-model.md` §6.2 (enforcing §4 Invariant #2 alongside #1)

## Context

§4 Invariant #2 (**Anti-Exfiltration**) requires the verified Gatekeeper to prove that no ephemeral workspace simultaneously holds *untrusted input* + *sensitive state/secrets* + *unrestricted external egress* unless explicitly overridden by a human policy. Without a mechanical type/label system, three architectural attacks break this guarantee once the system grows past a single box:

1. **Ambient network & DNS covert channels.** If a microVM gets a virtual NIC or raw DNS resolver, a prompt-injected workload with no HTTP egress can still exfiltrate secrets via DNS queries (`<hex-secret>.attacker.com`) or raw UDP/ICMP.
2. **Multi-hop & store-and-forward laundering.** Checking one workspace in isolation fails when `W1[untrusted, sensitive, egress=none]` pipes secrets to `W2[egress=unrestricted]` (or to a permanent ingress-facing service `V1 <-> P1`), or writes secrets to an output volume later mounted by `W2`.
3. **Planner-forged overrides.** `AIShell` (Layer 3) is an *untrusted planner*; if an override is a plain boolean inside the workspace spec, a compromised planner can simply set `override: true`.

## Options & Trade-offs

| Option | Mechanism | Guarantees | Architectural Costs / Failure Modes |
| :--- | :--- | :--- | :--- |
| **1. Local 3-Bit Node Flags** | Tag each workspace with local booleans (`untrusted`, `sensitive`, `egress`); deny if all three are set. | Trivial proof (~10 LOC); minimal schema. | Broken under >1 component: allows 2-hop pipe/volume laundering; collapses allowlisted proxy and open internet into one bit (causing override fatigue). |
| **2. Full Dynamic IFC Lattice (DIFC / HiStar-style)** | Runtime per-object secrecy/integrity lattice with dynamic byte/IPC taint tracking and runtime declassifiers. | Expressive fine-grained flow tracking across multi-principal apps. | Impossible across opaque Linux FFI microVMs without custom kernel/runtime instrumentation (violates §5 non-goals); label creep and unverified declassifiers bloat Layer 1. |
| **3. Static Graph Taint Closure + Proxy-Only Egress + Scoped Human Overrides** | Coarse box-wall labels `(integrity, sensitivity)` propagated to least fixed point over the directed dataflow graph, paired with zero-NIC proxy-only egress classes and out-of-band human override tokens. | Mechanically verifiable on a small finite graph; blocks DNS tunneling, 2-hop pipe smuggling, and store-and-forward volume laundering; respects opaque FFI boundaries. | Coarse granularity (taints whole boxes/volumes); relies on Egress Proxy `P2` enforcing L7 allowlists (formally verified in Stage 3). |

## Provisional Recommendation

Adopt **Option 3 (Static Graph Taint Closure + Proxy-Only Egress + Scoped Human Overrides)**:

### 1. Fail-Closed Source Labels (Box-Wall Granularity)
- **Sensitivity (`Public < Sensitive`):**
  - Every `Secret` primitive is unconditionally `Sensitive`.
  - Every `State Volume` declares `sensitivity: sensitive | public`, defaulting to **`sensitive`** (fail-closed).
- **Integrity (`Trusted < Untrusted`):**
  - Tagged `Untrusted`: any workspace proposed by an untrusted planner (e.g., `AIShell`) or carrying external/user payloads; any external `Ingress` pipe (`P1`); any `Artifact` or `State Volume` marked `untrusted`; and external `Egress` (`P2`) responses (`unrestricted` is always `Untrusted`; `restricted(policy_id)` defaults `Untrusted` unless a human-signed `SystemSpec` policy attests `response_integrity: trusted`, e.g., a hash-verified mirror).

### 2. Zero Ambient Network & Proxy-Only Egress Classes
- Layer 2 enforces **zero `virtio-net` NIC, zero shared `localhost`, and zero raw TCP/UDP/DNS** inside microVMs. All network egress traverses an explicit `vsock` Pipe to Layer 2's Egress Proxy (`P2`).
- Declared egress classes:
  - `none` (default): no egress pipe wired (zero packets, zero DNS).
  - `restricted(policy_id)`: L7 allowlist (host/method/path) terminated at `P2`. **Proxy-side DNS only:** guests send L7 requests over `vsock` and `P2` validates the allowlist *before* resolving DNS, killing DNS covert channels.
  - `unrestricted`: general external internet/DNS via `P2`.
- **Honest exfil boundary:** Only `none` is unconditionally exfil-proof; even `restricted` multi-tenant allowlists (e.g., `api.github.com`, `s3`) permit URL/body exfiltration. Therefore `restricted(policy_id)` alongside `Untrusted ∧ Sensitive` is **denied by default** unless explicitly opted into by a human-authored `SystemSpec` policy rule after auditing that allowlist.

### 3. Transitive Graph Check, Scoped Overrides & Declassification
- Build finite directed dataflow graph `G = (N, E)` over active permanent services, proposed workspace, volumes, secrets, and `P1`/`P2`. Edges: `Secret -> Actor`, `Vol -> Actor` (read/fork/branch mount), `Actor -> Vol` (write/commit/output mount), and **bidirectional** `Actor1 <-> Actor2` for declared `vsock` pipes (capturing return-channel flows, e.g., an ingress-facing web app tainting its DB with untrusted user data). Snapshot reads (`ro`/`fork_discard`) are strictly unidirectional `Vol -> Actor`, so forking a DB never creates a path back to `P1`; wiring a live `vsock` pipe into a service backing `P1` does trigger `Inv2` because writes can flow out `P1`.
- Any output volume or committed branch written by node `n` persistently inherits `L(n)`, closing store-and-forward laundering.
```text
L(n) = src_label(n) ⊔ ⊔_{(u -> n) ∈ E} L(u)          // monotone least fixed point
ExternalSink(n) ⇔ (egress(n) != None) ∨ (n connects to Ingress P1)

Inv2 (Anti-Exfil):
  ∀ n ∈ ReachableFrom(W_ephemeral):
    (L(n).integrity == Untrusted ∧ L(n).sensitivity == Sensitive ∧ ExternalSink(n))
    ⇒ Authorized(W_ephemeral, n)
```
- **Human Overrides (`Authorized`):** Never accepted inside an `AIShell` spec. Requires either a human-authored `SystemSpec` policy rule (for a specific `restricted(policy_id)`) or an out-of-band **Human Override Grant** (`spec_hash, target_egress, expires_at, reason, principal`) verified via a human-authenticated control channel (Stage 1: local CLI/TTY; Stage 2: signed capability token). Grants are single-use (bound to `hash(W_ephemeral)`), time-bounded, append-only audited, and **never** weaken Invariants #1 or #3.
- **Explicit Declassification:** Only a human review action (e.g., approving a §3 workspace diff before commit) may clear `Untrusted -> Trusted` on a committed volume, preserving `Sensitive` and logging an audit entry. Untrusted planners can never self-declassify.

## Consequences & Deferred Work

- **Coupling to ADR-0003:** MicroVM runner must support zero-NIC `vsock`-only guests; `SystemSpec` carries `sensitivity`, `integrity`, `egress` class, and out-of-band `OverrideGrant` validation.
- **Trust assumptions & deferred work:**
  - Gatekeeper proofs assume `P2` faithfully enforces L7 allowlists and proxy-side DNS; formally verifying `P2` is deferred to Stage 3 (Stage 1 uses a minimal host/FFI proxy).
  - Cryptographic hardware-key override tokens are deferred to Stage 2 (Stage 1 uses local human CLI confirmation).
  - Microarchitectural side channels (timing/cache) and volume-size covert channels are out of scope for Stage 0–2.

## Human Decision Needed

1. **`restricted(policy_id)` under `Untrusted ∧ Sensitive`:** Confirm conservative default (**deny unless explicitly opted into** in human-authored `SystemSpec` policy) vs. treating all `restricted` allowlists as automatically exempt from Invariant #2?
2. **Bidirectional `vsock` pipe tainting:** Confirm conservative bidirectional propagation by default (so a DB written by an ingress-facing web app automatically carries `Untrusted` user data when forked by an AI workspace), vs. requiring explicit directional annotations on every pipe?
3. **Override ergonomics in Stage 1:** Is local TTY/CLI confirmation bound to `workspace_spec_hash` + short TTL sufficient for Stage 1 before signed capability tokens in Stage 2?
