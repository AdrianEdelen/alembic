# Minimal Functional OS: Swarm-Ready Design Brief

A pure-functional, capability-based OS with a tiny formally verified core, **Nix used strictly off-host as an FFI package factory**, and **ephemeral branched workspaces** as a first-class primitive — built incrementally for both reliable servers and safe AI-native workflows.

> [!IMPORTANT]
> **North Star (Avoid Reinventing Existing Tools):** Reuse existing plumbing underneath (`KVM`/microVMs, Nix `pkgs.*` image builds, `btrfs`/`ZFS` snapshots). Do **not** spend 90% of effort reinventing `microvm.nix`, Talos, LionsOS, or a local E2B wrapper. The genuinely novel core is the **tiny, formally verified Gatekeeper + unified permanent/ephemeral branch-and-commit state model**, with a clean path to replace messy Linux boxes with verified native components over time.

---

## 1. System Topology

```mermaid
flowchart TB
    subgraph Build["Off-Host Build Factory (Dev Machine / CI — not on target OS)"]
        Nix["Nix pkgs.* / OCI (builds RO single-app images, no NixOS/systemd)"]
        NativeBuild["Verified Native Compiler (Rust + formal contracts)"]
    end

    subgraph L3["Layer 3: Control & Future AI Interface"]
        API["Typed Control API (push generation, spawn workspace, commit/rollback)"]
        AIShell["Future: Prompt-First AI Shell (untrusted planner)"]
    end

    subgraph L2["Layer 2: Isolated Workloads (Zero Shared localhost or /)"]
        subgraph Pure["Pure Native Components (grows over time)"]
            P1["Ingress / TLS Proxy"]
            P2["DNS / Egress Policy"]
        end
        subgraph FFI["Permanent Linux FFI Boxes (MicroVMs)"]
            V1["MicroVM: Web App"]
            V2["MicroVM: Postgres"]
        end
        subgraph Eph["Ephemeral Workspaces (On-Demand)"]
            W1["Throwaway Task Box (branched CoW state)"]
        end
    end

    subgraph L1["Layer 1: Verified Pure Core (Tiny PID 1 — Formal Proof Target)"]
        Gate["Verified Gatekeeper (checks generations + ephemeral workspace policies)"]
        Sup["PID 1 Supervisor (pure state machine)"]
        StateMgr["State Manager (CoW snapshots, branching, A/B switch)"]
        SecBroker["Secret Broker (RAM-only decryption)"]
    end

    subgraph L0["Layer 0: Isolation Floor"]
        Kernel["Stage 0-2: Linux + KVM + CoW FS (drivers only) / Far-future option: seL4 + LionsOS"]
    end

    Nix -- "RO FFI image" --> Sup
    NativeBuild -- "RO native binary" --> Sup
    AIShell -- "proposes workspace spec" --> API
    API --> Gate
    Gate -- "approved only if proofs hold" --> Sup
    Sup -- "launch + wire" --> P1
    Sup -- "launch + wire" --> P2
    Sup -- "launch + wire" --> V1
    Sup -- "launch + wire" --> V2
    Sup -- "launch + wire" --> W1
    P1 -- "explicit pipe" --> V1
    V1 -- "explicit pipe" --> V2
    StateMgr -- "1 state vol" --> V2
    StateMgr -- "branched snapshot" --> W1
    SecBroker -- "RAM secret" --> V1
    Sup --> Kernel
    StateMgr --> Kernel
```

---

## 2. The Six Core Primitives

| Primitive | Plain-English Role | Functional Equivalent |
| :--- | :--- | :--- |
| **System Spec** | Immutable declaration of the permanent base system. Updates switch atomically (`Gen N` -> `Gen N+1`) with instant rollback. | Top-level program |
| **Artifact** | Read-only, hash-addressed bundle: either a **Pure Native** binary or a **Nix-built Linux FFI** image (single app, no `systemd`). | Immutable function code |
| **State Volume** | The *only* persistent writable storage, backed by copy-on-write snapshots that can be **branched**, diffed, and committed or discarded. | Explicit `State_in -> State_out` |
| **Pipe (Capability)** | Point-to-point wire (`vsock`/socket), egress proxy rule, or hardware handle. Nothing is reachable unless wired. | Explicit function argument |
| **Secret** | Encrypted at rest, decrypted into RAM by the Secret Broker, injected only into its declared consumer. | Scoped runtime capability |
| **Ephemeral Workspace** | A temporary, Gatekeeper-verified child graph spun up on demand (by a human or AI) on branched state, then committed or destroyed with zero leftover drift. | Sandboxed pure transaction |

---

## 3. Inside the Linux FFI Boundary & Ephemeral Workspace Lifecycle

Nix stays off-host as an ecosystem compiler; purity is enforced strictly **at the microVM wall**:

```mermaid
flowchart LR
    subgraph OffHost["Off-Host"]
        Pkg["Nix pkgs.postgres (no NixOS module)"]
    end

    subgraph Host["Host (Verified Pure Core)"]
        Art["RO Hash Image"]
        Vol["CoW State Volume"]
        Pipe["Point-to-Point Pipe (vsock)"]
        Sec["RAM Secret"]
    end

    subgraph Guest["MicroVM (Untrusted Linux FFI Box)"]
        Shim["Tiny Guest Shim (~200 LOC)"]
        App["Unmodified Linux App"]
    end

    Pkg -- "compiles" --> Art
    Art -- "read-only root" --> Shim
    Vol -- "mapped to /var/lib/app" --> Shim
    Pipe -- "bridged to local socket" --> Shim
    Sec -- "injected in RAM" --> Shim
    Shim -- "execs with fake Linux view" --> App
```

How an untrusted planner (human or AI) safely runs ephemeral work on branched state:

```mermaid
flowchart LR
    Req["Proposal (human or untrusted AI)"] --> Check["Verified Gatekeeper (checks policy + non-interference)"]
    Check -- "violates invariant" --> Deny["Rejected before launch"]
    Check -- "proven safe" --> Branch["Branch CoW State Volume"]
    Branch --> Run["Run Isolated MicroVM / Native Box"]
    Run --> Diff["Inspect Output / State Diff"]
    Diff -- "approve" --> Commit["Atomic Commit to State"]
    Diff -- "reject / timeout" --> Drop["Discard Branch (zero drift)"]
```

---

## 4. Formal Verification Scope (Layer 1 Only)

Borrow the **Rattle pattern** (tiny systems code + mathematical contracts, with AI helping write/check proofs), using **mature tools available today** (e.g., `Kani`/`Verus` for Rust contracts, `TLA+`/`Lean` for state machines) — do *not* block on Rattle's unmaintained research compiler.

1. **Reachability & Non-Interference:** Prove component `A` cannot reach component `C` or secret `S` without a declared wire.
2. **Information-Flow Guard (Anti-Exfiltration):** Prove an ephemeral workspace cannot simultaneously hold *untrusted input* + *sensitive secret/private volume* + *unrestricted external egress* unless explicitly overridden by a human policy.
3. **State Exclusivity:** Prove no two live writers mount the same writable State Volume or branch simultaneously, and nothing writes outside declared volumes.
4. **Atomic A/B Updates & Commits:** Prove power loss at any step leaves a cleanly bootable generation and uncorrupted state.
5. **Core Component Contracts:** Prove memory safety and `requires`/`ensures` contracts on small native components (Gatekeeper, Secret Broker, Ingress) as they are written.

---

## 5. Hard Non-Goals (Tar-Pit Guardrails)

Swarm workers must **NOT** build or propose any of the following in Stage 0–2:
- **No custom kernel or hardware drivers.** Stage 0–2 commit cleanly to Linux + KVM + CoW FS.
- **No premature dual-backend abstraction for seL4.** Keep Layer 1 minimal so an seL4/LionsOS floor remains conceptually possible later, but do not build an abstraction layer for it on Day 1.
- **No desktop GUI, Wayland forwarding, or GPU sharing** in Stage 0–2. Headless server/workspace workflows first.
- **No NixOS `services.*` modules or `systemd` inside FFI boxes.** Pull *packages* (`pkgs.*`) only, launched by the tiny guest shim.
- **No library of typed config generators for hundreds of upstream apps.** For FFI boxes, keep the OS contract strictly at the *box boundary* (state volume, pipes, secrets, raw config payload).

---

## 6. Open Architectural Cracks (Resolve via ADRs Before Coding)

Do not hand-wave these — each requires a short **1-page ADR** (2–3 concrete options + trade-offs) approved by the human before implementation:

1. **Binary State Merging vs. Locking:** CoW branching works cleanly for files/repos, not concurrent DB edits. Decide default semantics (strict single-writer lock vs. read-only input volume + new output volume).
2. **External Egress & Taint Labeling:** Define how the Gatekeeper classifies *untrusted input*, *sensitive state/secrets*, and *external egress/DNS* so the anti-exfiltration proof is mechanically checkable, not hand-wavy.
3. **Stage 0/1 Concrete Stack Picks:**
   - MicroVM runner: `libkrun` vs. Firecracker vs. Cloud Hypervisor
   - CoW storage backend: `btrfs` vs. `ZFS` vs. `dm-thin`/overlay
   - Formal verification toolchain: `Kani`/`Verus` vs. `TLA+`/`Lean`
   - `SystemSpec` representation: typed Rust/CUE/Nickel/JSON-schema/etc.

---

## 7. Staged Plan

| Stage | Goal & Concrete Deliverable | Exit Gate (Human Review) |
| :--- | :--- | :--- |
| **Stage 0: Repo, Dev Env, CI & ADRs** | Initialize repo (under `~/src/<name>`), reproducible Nix `flake.nix` devShell, repo-owned `AGENTS.md` + PR template encoding Section 8 rules, CI pipeline (format, lint, test, + a minimal "hello proof" formal-checker smoke test), and the 3 ADRs from Section 6. | Human approves ADRs; CI + proof smoke test run green locally and in CI. |
| **Stage 1: Minimal Vertical Slice** *(on normal Linux / dev VM)* | End-to-end proving ground: **(1)** build 1 read-only single-app FFI image via Nix `pkgs.*`; **(2)** run it as 1 permanent FFI service with 1 CoW State Volume + 1 `vsock` Pipe via tiny guest shim; **(3)** spawn 1 ephemeral workspace on branched state, inspect diff, commit or discard; **(4)** prove via the Gatekeeper's formal model & tests that a policy-violating workspace is rejected before launch. | Human runs the vertical slice, reads the core code comfortably, and confirms rejection proof works. |
| **Stage 2: Bootable Appliance OS** | Move Stage 1 onto a stripped Linux+KVM boot image as PID 1; add atomic A/B boot switching + rollback and RAM Secret Broker; remove SSH and legacy userspace. | Clean boot, upgrade, and forced-rollback test in QEMU. |
| **Stage 3: Grow Purity Up & Down** | Gradually replace FFI infra (ingress proxy, DNS/egress policy, backups) with verified native components; expose typed ephemeral workspaces to a prompt-first AI shell; optionally evaluate seL4/LionsOS floor on fixed hardware. | Incremental per-component PRs. |

---

## 8. Swarm Operating Rules (Anti-Vibeslop & Human-Paced Review)

The human wants **heavy AI assistance** without losing understanding or drowning in unreviewable AI code. Every swarm coordinator and worker must follow these rules strictly:

1. **PR-Based Flow Only — Human Merges Everything:** All work happens on focused feature branches opened as PRs (or clean local review branches before a remote exists). Never merge directly to `main`.
2. **Small, Single-Concern PRs:** Target **≤ 300–400 lines** of non-generated code per PR (excluding lockfiles/fixtures). Split big tasks vertically into reviewable slices instead of giant dumps.
3. **Strict WIP Cap (Pace Control):** Keep **at most 1–2 PRs open awaiting human review** at a time. Do *not* stack 4–5 speculative PRs deep while waiting — pause at the review gate so the human can steer before downstream code builds on wrong assumptions.
4. **Design Before Code (ADR Gate):** Never silently commit the repo to an open architectural choice (Section 6). Open a 1-page ADR PR first and wait for human sign-off.
5. **Mandatory Plain-English PR Brief ("Teach While Shipping"):** Every PR description must include:
   - **What changed & why** (3–5 concise bullets in plain English; explain any OS or formal-methods jargon introduced).
   - **Exact verification run** (commands + pass/fail output for tests, linters, and formal proofs).
   - **Trade-offs / shortcuts** (explicitly flag anything deferred, rough, or tricky).
   - **Review map** (the top 2–3 files/functions to inspect first so review takes ~5–10 minutes).
6. **Hard Verification Integrity:** No PR is marked ready for review unless CI/tests/proofs pass. Workers may **never** delete a failing test, weaken a formal invariant, stub out isolation checks, or sneak in `unsafe`/`todo!()` to get green CI. If a proof or check is genuinely stuck, stop and escalate to the human.
7. **Suckless Simplicity Check:** Prefer small, boring, readable code over premature traits, frameworks, or abstraction layers. If a PR feels complicated to explain in 5 bullets, split or simplify it first.
