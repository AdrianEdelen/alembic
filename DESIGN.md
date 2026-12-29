# Alembic Design

Alembic is a capability-based isolation runtime for untrusted AI agents and tasks on Linux. It combines a small Rust + Lean 4 policy core, zero-NIC Cloud Hypervisor microVMs, and copy-on-write (CoW) state volumes.

- **Alembic** — Host-installable Linux runtime (`alembicd`, `alembicctl`, zero A/B boot knowledge).
- **AlembicOS** — Minimal bootable appliance packaging built on the same Layer 1 core (PID 1 supervises stock `alembicd` unmodified; OS updates live on a separate OS-owned endpoint).

Reuse existing plumbing underneath (`KVM`, Btrfs snapshots, upstream Nix `pkgs.*` and OCI images) and keep the novel core small and auditable.

---

## Architecture & Layers

```mermaid
flowchart TB
    subgraph OffHost["Off-Host / Upstream"]
        ArtSrc["Upstream Nix pkgs.* / OCI images (RO, no systemd)"]
    end

    subgraph L3["Layer 3: Control & Untrusted Planners"]
        API["Control API (Operator & Planner Unix sockets)"]
        CLI["alembicctl / Future GUI / External Agents"]
    end

    subgraph L2["Layer 2: Isolated Workloads (Zero Shared localhost or /)"]
        Proxies["Egress Proxy & Ingress Proxy"]
        Svc["Permanent FFI Services (MicroVMs)"]
        Ws["Ephemeral Workspaces (CoW branches)"]
    end

    subgraph L1["Layer 1: Core Runtime (Rust + Lean 4 Model)"]
        Gate["Gatekeeper (HostPolicy + Admission Checks)"]
        State["State Manager (CoW snapshots, CAS, leases)"]
        Sec["Secret Broker (RAM-only AEAD vault)"]
        Boot["A/B Boot Store (AlembicOS QEMU only)"]
        Vmm["VMM Launcher (Cloud Hypervisor + virtiofsd)"]
    end

    subgraph L0["Layer 0: Isolation Floor"]
        Kernel["Linux + KVM + Btrfs (-O squota)"]
    end

    ArtSrc -- "RO image" --> Vmm
    CLI --> API
    API --> Gate
    Gate --> State
    Gate --> Sec
    Gate --> Vmm
    Vmm --> Proxies
    Vmm --> Svc
    Vmm --> Ws
    Proxies -- "AF_VSOCK" --> Svc
    Proxies -- "AF_VSOCK" --> Ws
    State --> Kernel
    Vmm --> Kernel
    Boot --> Kernel
```

---

## Core Primitives

| Primitive | Role |
| :--- | :--- |
| **`SystemSpec`** | Complete system/workspace graph evaluated by Gatekeeper before launch. |
| **Artifact** | Read-only image: native binary or single-app Linux FFI image (`pkgs.*` or OCI, no `systemd`). |
| **State Volume** | The only persistent writable storage; CoW snapshots that can be branched, diffed, and committed or discarded. |
| **Pipe (`AF_VSOCK`)** | Point-to-point host↔guest wire or proxy rule. Nothing is reachable unless declared. |
| **Secret** | ChaCha20-Poly1305 encrypted at rest; unsealed into verified `/dev/shm` tmpfs only for its declared consumer and zero-wiped on drop. |
| **Ephemeral Workspace** | Gatekeeper-admitted microVM running on a CoW branch; exits cleanly into a host-side diff before commit or discard. |

---

## Storage & State Exclusivity

- **Volume modes:**
  - `exclusive` (fail-closed default — databases and binary state): single-writer lease (`None | Permanent(svc) | Maint(ws)`). Live mutations traverse declared `AF_VSOCK` pipes; offline changes use `exclusive_maintenance` on a CoW branch.
  - `branchable` (opt-in — repos, configs, document trees): no permanent service may mount RW. Concurrent workspaces clone distinct branches from `S_base`; commit requires clean exit, unmount, `fsync`, RO seal, and atomic CAS (`vol.head == S_base ⇒ vol.head := S_branch`). Conflicts fail without in-core merging.
- **Mount intents:** `ro`, `fork_discard` (private writable clone destroyed on exit), `output` (new volume published on clean exit), `branch_commit` (`branchable` only), and `exclusive_maintenance` (`exclusive` only).
- **Host-side safety:** Diffs run on the host's trusted Btrfs tree with `O_NOFOLLOW` and chained-relative symlink rejection (never mounting untrusted guest block filesystems on the host kernel). `/dev/vda` uses `mkfs.btrfs -O squota` with `qgroup destroy` on delete, and `StateManager` blocks `CommitBranch` while a VM holds a live branch lock (`attached_pid` with dead-PID auto-clearing).

---

## Information Flow, Egress & Trust Boundary

- **Host-authoritative `HostPolicy` vs. untrusted `WorkspaceReq`:** Layer 1 persists `HostPolicy` (volume modes, `sensitivity`/`integrity` labels, live services/pipes, opt-in policies, trusted override Ed25519 keys) alongside storage metadata in a single atomic `state.json` under `state.lock` (dead-PID lock recovery, atomic write-sync-rename). Callers submit `WorkspaceReq` only; Layer 1 assembles the authoritative `SystemSpec` before admission.
- **Tiered Control API:** Separate `Operator` and `Planner` Unix sockets authenticated with `SO_PEERCRED`. `Planner` writes are forced `Integrity::Untrusted`, and `decision.workspace_untrusted` propagates onto committed and conflict-retained snapshots until explicitly human-declassified.
- **Labels & transitive closure:**
  - `sensitivity`: `Public < Sensitive` (secrets and default volumes are `Sensitive`).
  - `integrity`: `Trusted < Untrusted` (external planners, ingress pipes, `unrestricted` egress, and external artifacts start `Untrusted`).
  - Taint propagates across mounts, pipes, and all lease kinds (`Permanent`, `Maint`, `Branch`).
- **Zero-NIC proxy-only egress:** MicroVMs boot with zero `--net` devices, zero shared `localhost`, and zero raw DNS. Egress traverses `AF_VSOCK` to the host egress proxy:
  - `none` (default): no egress pipe wired.
  - `restricted(policy_id)`: L7 allowlist with proxy-side DNS resolution. Denied alongside `Untrusted ∧ Sensitive` unless opted in by host policy.
  - `unrestricted`: taints the actor `Untrusted`; denied alongside `Untrusted ∧ Sensitive` without a valid human override.
- **Authenticated human overrides:** `OverrideGrant` carries an Ed25519 signature over `b"alembic-override-v1:" || canonical_json(...)` checked strictly against out-of-band host `trusted_override_pubkeys`. Default `admit_workspace` passes empty keys and fails closed.
- **Non-root guest & cgroups:** `virtiofsd` squashes UID/GID to `65534:65534`; `guest-shim` drops all 41 capabilities (`0..=40`) and uses `SOCK_CLOEXEC`/`accept4`/`F_DUPFD_CLOEXEC`. Appliance PID 1 places itself in `/sys/fs/cgroup/init.scope` before enabling CPU/RAM/PID controllers under `/sys/fs/cgroup/boxes/`.
- **Strict runtime/OS separation:** `alembic` (`control-api`, `alembicd`, `alembicctl`) carries zero A/B boot knowledge. In AlembicOS, PID 1 (`appliance-init`) verifies slots, supervises stock `alembicd` unmodified, and exposes OS updates on a separate `/run/alembic/os-update.sock` endpoint so `alembicd` never holds write access to boot slots or update keys.
- **Signed A/B slots (AlembicOS QEMU scaffolding):** `crates/ab-boot` verifies Ed25519-signed `GenerationMeta` against an immutable initramfs key and monotonic `/etc/alembic/ab-min-security-version` floor. This swaps only a userspace binary in the QEMU initramfs and is explicitly scaffolding to be retired for native Linux atomic OS updates (signed UKIs + `systemd-boot`/`systemd-sysupdate`, `bootc`, or NixOS generations) on bare metal.

---

## Formal Verification Boundaries

Lean 4 proofs (`proofs/`, `0 sorry`, `-DwarningAsError=true`) verify policy and state-machine invariants inside the modeled core, paired with randomized Rust↔Lean differential checks (`alembic-fuzz-diff`):

- `proofs/Gatekeeper.lean` — anti-exfiltration, conservative restricted egress, system-wide mount exclusivity, `unrestricted` egress tainting, invalid ID rejection, and fail-closed override soundness (signature check supplied as an explicit boolean oracle by `ed25519-dalek`).
- `proofs/StateMachine.lean` — state exclusivity and catalog consistency across CoW operations and CAS conflict rejection.
- `proofs/AbBoot.lean` — A/B slot transition and monotonic `security_version` floor invariants (scoped strictly to AlembicOS QEMU prototype scaffolding).

Unverified boundaries outside Lean (guarded by fuzzing, red-team, and QEMU chaos tests): Linux kernel/KVM, Cloud Hypervisor, `virtiofsd`, Btrfs, lockfile recovery, Ed25519 cryptography, and third-party HTTP/TLS/tar crates (`httparse`, `http`, `rustls`, `tar`, `flate2`).

---

## Stack & Hard Non-Goals

- **Stack:** Cloud Hypervisor + `virtiofsd` (zero-NIC `AF_VSOCK`), Btrfs (`-O squota`), Lean 4, canonical JSON wire IR, `pkgs.makeModulesClosure`, and upstream-only app ingestion (no forked `nixpkgs`).
- **Out of scope for Stage 0–2:**
  - No custom kernel or hardware drivers.
  - No premature seL4/LionsOS dual-backend abstraction.
  - No desktop GUI, Wayland forwarding, or GPU sharing.
  - No NixOS `services.*` modules or `systemd` inside FFI microVMs.
  - No typed config generator library for upstream apps.

---

## Known Gaps & Next Phase

1. Ship packaging (systemd/NixOS unit) for a dedicated non-root `Planner` UID alongside declarative `alembicd --config`, real upstream OCI runtime metadata/caching, and workstation CLI ergonomics.
2. Retire `ab-boot` QEMU scaffolding in favor of native Linux atomic OS updates (signed UKIs + `systemd-boot`/`systemd-sysupdate`, `bootc`, or NixOS generations) if AlembicOS moves to bare metal.
