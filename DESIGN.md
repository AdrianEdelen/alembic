# Alembic Design

Alembic is a capability-based isolation runtime for untrusted AI agents and tasks on Linux. It combines a small Rust + Lean 4 policy core, zero-NIC Cloud Hypervisor microVMs, and copy-on-write (CoW) state volumes.

- **Alembic** — Host-installable Linux runtime (`alembicd`, `alembicctl`, `alembic-mcp`, zero A/B boot knowledge).
- **AlembicOS** — Minimal bootable appliance packaging built on the same Layer 1 core (PID 1 supervises stock `alembicd` unmodified; OS updates live on a separate OS-owned endpoint).

Reuse existing plumbing underneath (`KVM`, Btrfs snapshots, upstream Nix `pkgs.*` and OCI images) and keep the novel core small and auditable.

---

## Architecture & Layers

```mermaid
flowchart TB
    subgraph OffHost["Off-Host / Upstream"]
        ArtSrc["Upstream OCI images / Nix pkgs.* (RO, no systemd)"]
    end

    subgraph L3["Layer 3: Control & Untrusted Planners"]
        API["Control API (Operator & Planner Unix sockets)"]
        CLI["alembicctl / alembic-mcp / Future GUI"]
    end

    subgraph L2["Layer 2: Isolated Workloads (Zero Shared localhost or /)"]
        Proxies["Egress Proxy (TLS + Auth Inject) & Ingress Proxy"]
        Planner["Planner Box (Interactive PTY + AF_VSOCK -> planner.sock)"]
        Svc["Permanent FFI Services (MicroVMs)"]
        Ws["Ephemeral Workspaces (CoW branches)"]
    end

    subgraph L1["Layer 1: Core Runtime (Rust + Lean 4 Model)"]
        Gate["Gatekeeper (HostPolicy + SessionGrant + Admission)"]
        State["State Manager (CoW snapshots, CAS, leases, state.json)"]
        Sec["Secret Broker (RAM-only AEAD vault)"]
        Boot["A/B Boot Store (AlembicOS QEMU only)"]
        Vmm["VMM Launcher (Cloud Hypervisor + virtiofsd)"]
    end

    subgraph L0["Layer 0: Isolation Floor"]
        Kernel["Linux + KVM + Btrfs (-O squota)"]
    end

    ArtSrc -- "RO image / layer cache" --> Vmm
    CLI --> API
    Planner -- "AF_VSOCK" --> API
    API --> Gate
    Gate --> State
    Gate --> Sec
    Gate --> Vmm
    Vmm --> Proxies
    Vmm --> Planner
    Vmm --> Svc
    Vmm --> Ws
    Proxies -- "AF_VSOCK" --> Svc
    Proxies -- "AF_VSOCK" --> Ws
    Proxies -- "AF_VSOCK" --> Planner
    State --> Kernel
    Vmm --> Kernel
    Boot --> Kernel
```

---

## Core Primitives

| Primitive | Role |
| :--- | :--- |
| **`SystemSpec`** | Complete system/workspace graph evaluated by Gatekeeper before launch. |
| **Artifact** | Read-only image: native binary or single-app Linux FFI image (`pkgs.*` or OCI with `oci-meta.json`, no `systemd`). |
| **State Volume** | The only persistent writable storage; CoW snapshots that can be branched, diffed, and committed or discarded. |
| **Pipe (`AF_VSOCK`)** | Point-to-point host↔guest wire or proxy rule. Nothing is reachable unless declared. |
| **Secret** | ChaCha20-Poly1305 encrypted at rest; unsealed into verified `/dev/shm` tmpfs only for its declared consumer (or injected host-side as an HTTP header by `egress-proxy`) and zero-wiped on drop. |
| **Ephemeral Workspace** | Gatekeeper-admitted microVM running on a CoW branch; exits cleanly into a host-side diff before commit or discard. |
| **Planner Box (`SessionGrant`)** | Interactive zero-NIC microVM running an untrusted agent CLI with an in-memory, process-lifetime-bound capability grant, sanitized PTY relay (raw-mode `termios` + `SIGWINCH` resize), and `AF_VSOCK` bridge to `planner.sock`. |

---

## Storage & State Exclusivity

- **Volume modes:**
  - `exclusive` (fail-closed default — databases and binary state): single-writer lease (`None | Permanent(svc) | Maint(ws)`). Live mutations traverse declared `AF_VSOCK` pipes; offline changes use `exclusive_maintenance` on a CoW branch.
  - `branchable` (opt-in — repos, configs, document trees): no permanent service may mount RW. Concurrent workspaces clone distinct branches from `S_base`; commit requires clean exit, unmount, `fsync`, RO seal, and atomic CAS (`vol.head == S_base ⇒ vol.head := S_branch`). Conflicts fail without in-core merging.
- **Mount intents:** `ro`, `fork_discard` (private writable clone destroyed on exit), `output` (new volume published on clean exit), `branch_commit` (`branchable` only), and `exclusive_maintenance` (`exclusive` only).
- **Single atomic metadata store:** Storage catalog (`volumes`, `snapshots`, `branches`, `leases`, `owner_session`) and `HostPolicy` persist together in a single atomic `state.json` under `state.lock` (kernel `flock(2)`, atomic write-sync-rename), eliminating cross-file crash split-brain.
- **Host-side safety & transfer policy:** Diffs and streamed `import`/`export` run on the host's trusted tree with `O_NOFOLLOW`, FIFO/device/setuid rejection, and symmetric intra-volume relative symlink preservation (escaping or chained-loop symlinks are rejected). `/dev/vda` and optional host loopback images use `mkfs.btrfs -O squota` with `qgroup destroy` on delete, and `StateManager` blocks `CommitBranch` while a VM holds a live branch lock (`attached_pid` with dead-PID auto-clearing).
- **OCI image lifecycle:** `oci-fetcher` streams compressed layers to Fetcher Box staging disk with on-the-fly SHA-256 verification, caches layers content-addressed as RO snapshots (with pull locking and Bearer 401 token refresh), parses sanitized `oci-meta.json` (`ENV`/`PATH`/`WORKDIR`/`ENTRYPOINT`/`CMD`) inside `guest-shim`, and supports `alembicctl image rm` with unreferenced layer GC.

---

## Information Flow, Egress & Trust Boundary

- **Host-authoritative `HostPolicy` vs. untrusted `WorkspaceReq`:** Layer 1 owns volume modes, `sensitivity`/`integrity` labels, live services/pipes, opt-in policies, and trusted override Ed25519 keys inside `state.json`. Callers submit `WorkspaceReq` only; Layer 1 assembles the authoritative `SystemSpec` before admission.
- **Tiered Control API & operator group:** Separate `Operator` (`control.sock`, `0o660 root:alembic` with `ProtectHome=yes` and alias-only `rootfs`) and `Planner` (`planner.sock`, dedicated non-root UID) Unix sockets authenticated with `SO_PEERCRED`. `Planner` writes are forced `Integrity::Untrusted`, and `decision.workspace_untrusted` propagates onto committed and conflict-retained snapshots until explicitly human-declassified.
- **Ephemeral `SessionGrant` & bidirectional planner tainting:** `Sensitive` volumes stay `egress = none` in `HostPolicy`. Starting a Planner Box grants an in-memory-only `SessionGrant` (restricted policy only, never `Unrestricted`, attached volumes only, worker boxes strictly `egress = none`, revoked with per-session worker cancellation and `SIGKILL` teardown on disconnect, EOF, crash, or TTL). Planner sessions track `read_sensitive` ↔ `read_untrusted` bidirectionally to block cross-domain bridges in either direction. Standing `planner.sock` `PeerUid` taint state is in-memory in `v0.1.0` and resets on daemon restart.
- **Labels & transitive closure:**
  - `sensitivity`: `Public < Sensitive` (secrets and default volumes are `Sensitive`).
  - `integrity`: `Trusted < Untrusted` (external planners, ingress pipes, `unrestricted` egress, and external artifacts start `Untrusted`).
  - Taint propagates across mounts, pipes, and all lease kinds (`Permanent`, `Maint`, `Branch`).
- **Zero-NIC proxy-only egress & auth-header injection:** MicroVMs boot with zero `--net` devices, zero shared `localhost`, and zero raw DNS. Egress traverses `AF_VSOCK` to the host `egress-proxy` (built on `httparse`, `http`, and `rustls`, with incremental SSE streaming, configurable idle-read timeout, and strict chunked framing):
  - `none` (default): no egress pipe wired.
  - `restricted(policy_id)`: L7 allowlist with proxy-side DNS resolution, optional host-side auth-header injection (keeping raw API keys out of guest memory), and `Untrusted ∧ Sensitive` denial unless opted in by host policy.
  - `unrestricted`: taints the actor `Untrusted`; denied alongside `Untrusted ∧ Sensitive` without a valid human override.
- **Interactive PTY & MCP bridge:** `alembicctl agent` configures host raw-mode `termios` (RAII-restored on exit/signal) and forwards `TIOCGWINSZ`/`SIGWINCH` resizes over the framed PTY vsock channel while `PtySanitizer` strips dangerous OSC/DCS/APC/CSI/Bidi sequences. `alembic-mcp` is a minimal `#![forbid(unsafe_code)]` MCP server speaking strictly to `planner.sock`.
- **Authenticated human overrides:** `OverrideGrant` carries an Ed25519 signature over `b"alembic-override-v1:" || canonical_json(...)` checked strictly against out-of-band host `trusted_override_pubkeys`. Default `admit_workspace` passes empty keys and fails closed.
- **Non-root guest & cgroups:** `virtiofsd` squashes UID/GID to `65534:65534`; `guest-shim` drops all 41 capabilities (`0..=40`) and uses `SOCK_CLOEXEC`/`accept4`/`F_DUPFD_CLOEXEC`. `alembicd` enforces cgroup v2 `cpu`/`memory`/`pids` limits (strict by default; appliance PID 1 moves itself into `/sys/fs/cgroup/init.scope` before delegating `/sys/fs/cgroup/boxes/`).
- **Strict runtime/OS separation:** `alembic` (`control-api`, `alembicd`, `alembicctl`, `alembic-mcp`) carries zero A/B boot knowledge. In AlembicOS, PID 1 (`appliance-init`) verifies slots, supervises stock `alembicd` unmodified, and exposes OS updates on `/run/alembic/os-update.sock` so `alembicd` never holds write access to boot slots or update keys.
- **Signed A/B slots (AlembicOS QEMU scaffolding):** `crates/ab-boot` verifies Ed25519-signed `GenerationMeta` against an immutable initramfs key and monotonic `/etc/alembic/ab-min-security-version` floor. In the QEMU prototype, `boot_state.json` and `slots/{a,b}/gen` live under `/var/lib/alembic`; this swaps only a userspace binary in the QEMU initramfs and is explicitly scaffolding to be retired for native Linux atomic OS updates (signed UKIs + `systemd-boot`/`systemd-sysupdate`, `bootc`, or NixOS generations) on bare metal.
- **Host packaging:** Declarative `systemd` units (`packaging/systemd/`) and a NixOS module (`nixosModules.alembicd`) ship with `Delegate=yes` + `DelegateSubgroup=init.scope`, `ProtectHome=yes`, dedicated `alembic-planner` UID, `0o660 root:alembic` operator socket, single-process `root` daemon boundary in `v0.1.0`, and optional sparse loopback Btrfs `-O squota` (`RequiresMountsFor=/var/lib/alembic` + `--driver btrfs` fail-closed mount).

---

## Formal Verification Boundaries

Lean 4 proofs (`proofs/`, `0 sorry`, `-DwarningAsError=true`) verify policy and state-machine invariants inside the modeled core, paired with randomized Rust↔Lean differential checks (`alembic-fuzz-diff`):

- `proofs/Gatekeeper.lean` — anti-exfiltration, conservative restricted egress, system-wide mount exclusivity, `unrestricted` egress tainting, invalid ID rejection, fail-closed override soundness (signature check supplied as an explicit boolean oracle by `ed25519-dalek`), `SessionGrant` anti-exfiltration, and planner session tainting (`planner_taint_monotone`, `planner_taint_blocks_cross_domain_bridge`, `agent_session_start_blocks_sensitive_untrusted_online`).
- `proofs/StateMachine.lean` — state exclusivity, catalog consistency, `ownerSession` enforcement, `sealRo` taint propagation, `deleteSnapshot` pinning safety (`deleteSnapshot_never_removes_head_or_pinned`), and CAS conflict rejection (models cold-boot `cleanup_uncommitted`; live `alembicd` runs restart-safe `cleanup_dead_uncommitted`).
- `proofs/AbBoot.lean` — A/B slot transition and monotonic `security_version` floor invariants (scoped strictly to AlembicOS QEMU prototype scaffolding).

Unverified boundaries outside Lean (guarded by deterministic property/fuzz suites, red-team, and QEMU chaos tests): Linux kernel/KVM, Cloud Hypervisor, `virtiofsd`, Btrfs, lockfile recovery, symlink scanning, Ed25519 cryptography, `PtySanitizer`, and third-party HTTP/TLS/tar/gzip crates (`httparse`, `http`, `rustls`, `tar`, `flate2`).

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

## Known Gaps & Post-v0.1.0

1. Retire `ab-boot` QEMU scaffolding in favor of native Linux atomic OS updates (signed UKIs + `systemd-boot`/`systemd-sysupdate`, `bootc`, or NixOS generations) if AlembicOS moves to bare metal.
2. Add hardware TPM / UEFI Secure Boot monotonic anti-rollback counters and offline release signing keys.
3. Desktop GUI / Wayland / GPU / Flatpak boxes (headless runtime only in v0.1.0).
4. Independent third-party security audit before recommending production use.
