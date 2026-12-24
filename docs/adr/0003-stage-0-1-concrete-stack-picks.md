# ADR-0003: Stage 0/1 Concrete Stack Picks

- **Status:** Accepted
- **Resolves:** `functional-os-model.md` §6.3 (aligned with ADR-0001 and ADR-0002)

## Context

Stage 0/1 proves PureOS's vertical slice on a normal `x86_64-linux` host or dev VM (`nixpkgs/nixos-unstable`) and must promote cleanly into Stage 2's stripped Linux+KVM appliance without rewriting Layer 1 (Gatekeeper, PID 1 Supervisor, State Manager). Every pick respects §5 Hard Non-Goals: no custom kernel, no premature seL4 backend abstraction, no GUI/GPU, no NixOS `services.*`/systemd inside FFI boxes, and no app-config generator library.

## Provisional Recommendation

| Decision | Provisional Pick (Stage 0–1) | `nixpkgs` Attr (`x86_64-linux`) |
| :--- | :--- | :--- |
| **1. MicroVM Runner** | **Cloud Hypervisor + `virtiofsd`** | `cloud-hypervisor`, `virtiofsd` |
| **2. CoW Storage Backend** | **Btrfs** (loopback `.btrfs` in Stage 1 dev; native FS in Stage 2) | `btrfs-progs` (+ kernel ioctls) |
| **3. Formal Verification** | **Lean 4** for §4 #1–4; add **Verus** in Stage 1b/2 for #5 Rust contracts | `lean4` (Verus pinned later) |
| **4. `SystemSpec` Format** | **Canonical JSON wire IR + typed Rust ADTs** (mirrored 1-to-1 in Lean 4) | `rustc` / `serde` (no extra DSL) |

## 1. MicroVM Runner

| Option | Process & KVM Isolation | `vsock` & Zero-NIC | Storage (`virtio-blk` / `virtiofs`) | Kernel & ~200 LOC Shim | `nixpkgs` & Stage 1→2 Fit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Cloud Hypervisor** | Standalone `rust-vmm` process per box; mature Linux+KVM; `--seccomp true` (Supervisor sets namespaces/cgroups) | Native `virtio-vsock`; omit `--net` for strict zero-NIC (ADR-0002) | **Both:** RO `virtio-blk` (`erofs`/`squashfs` artifacts) + `virtiofs` (`virtiofsd`) | Direct `bzImage` boot (v39+) + initramfs shim; unmodified Nixpkgs kernel | Native `pkgs.cloud-hypervisor`; identical binary in Stage 1 dev & Stage 2 PID 1 |
| **Firecracker** | Standalone Rust VMM + battle-tested `jailer`; smallest TCB (~5 MiB, <125 ms) | Native `virtio-vsock`; strict zero-NIC | **Block-only** (`virtio-blk` raw images; `virtiofs` is an explicit non-goal) | Direct uncompressed minimal `vmlinux` + initramfs shim | Native `pkgs.firecracker`; requires custom-built uncompressed guest `vmlinux` |
| **`libkrun`** | Dynamic C-ABI `.so` linked in-process; host virtiofs inherits caller creds | `virtio-vsock` + optional TSI (must disable TSI to block ambient net) | `virtiofs`-centric (container layers) | Coupled to bundled `libkrunfw` kernel + `krun-init` container flow | Native `pkgs.libkrun` + `libkrunfw`; weak PID 1 separation & 2.x ABI churn |

- **Why Cloud Hypervisor:** Keeps VMM crashes isolated per process outside PID 1, enforces ADR-0002's zero-NIC `vsock`-only boundary, and boots unmodified Nixpkgs `bzImage` kernels directly (honoring §5's no-custom-kernel guardrail).
- **Decisive security win (`virtiofs` + `virtio-blk`):** Immutable Nix FFI artifacts mount as RO `virtio-blk` (`erofs`/`squashfs`), while `branchable` Btrfs subvolumes mount via sandboxed `virtiofsd`. Layer 1 diffs `S_base` vs `S_branch` on the host's trusted Btrfs tree **without ever mounting an untrusted guest ext4 block image on the host kernel** (closing a classic kernel fs-parser LPE surface).
- **Why not Firecracker or `libkrun`:** Firecracker's block-only non-goal forces fixed-size disk images and either unsafe host ext4 mounts or a throwaway diff VM for every repo branch. `libkrun` embeds the VMM in-process and fights our minimal guest shim with `libkrunfw`/`krun-init`.
- **Accepted cost:** Slightly higher overhead (~15–25 MiB vs Firecracker's ~5 MiB), no bundled `jailer` binary (Layer 1 Supervisor isolates each VMM + `virtiofsd` in namespaces/cgroups with `--seccomp true`), and one `virtiofsd` process per shared volume.

## 2. CoW Storage Backend

| Option | Kernel & Stage 1 Dev Friction | Atomic Snapshot / Clone / RO Seal | Diff (`S_base` vs `S_branch`) | ADR-0001 `exclusive` vs `branchable` | Stage 2 Appliance Fit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Btrfs** | Mainline Linux; Stage 1 runs inside a single loopback `mkfs.btrfs` file on any host FS | Atomic subvol snapshot (`-r`), O(1) RW clone, `property set ro true` | Exact structural diff via `btrfs send --no-data -p S_base S_branch` | `branchable` subvols via `virtiofs`; `exclusive` raw DB image in subvol via `virtio-blk` | Mainline kernel, low RAM, direct ioctls or `btrfs-progs` |
| **ZFS (OpenZFS)** | Out-of-tree CDDL kernel module; breaks across kernel bumps; dev-VM friction | Atomic `zfs snapshot`/`clone`; end-to-end checksums + scrub | Native `zfs diff` / `zfs send -i` | Cleanest native split: datasets (`branchable`) + `zvol` (`exclusive`) | Heavy ARC RAM tax; awkward in stripped Stage 2 & QEMU CI images |
| **`dm-thin` / `overlayfs`** | Mainline Linux; `dm-thin` needs LVM/loop thin-pool setup; `overlayfs` ubiquitous | `dm-thin`: atomic block snaps. `overlayfs`: **no** crash-consistent live snap | `dm-thin`: block-only (no safe host file diff). `overlayfs`: non-atomic copy-back | `dm-thin` strong for DB blocks, weak for file diffs; `overlayfs` fails DB copy-up & §4 #4 | `dm-thin` metadata-pool exhaustion risk; `overlayfs` disqualified |

- **Why Btrfs:** Mainline Linux with zero repartitioning on Stage 1 dev hosts (single loopback `.btrfs` image) and identical semantics on Stage 2's native state partition.
- **ADR-0001 mechanics:** Atomic `btrfs subvolume snapshot -r` yields crash-consistent live DB `fork_discard` images (guest WAL recovers on `virtio-blk` flush boundaries); unmounted branches seal RO cleanly; `btrfs send --no-data -p S_base S_branch` emits exact creates/writes/deletes/renames (unlike `find-new`, which misses deletions). Atomic `HEAD` CAS commits swap a per-volume pointer manifest/symlink via `fsync` + atomic rename on the same Btrfs metadata tree under the exclusive lease.
- **Why not ZFS / `dm-thin` / `overlayfs`:** ZFS's out-of-tree module and ARC footprint add heavy Stage 1–2 drag; `dm-thin` cannot safely diff file trees without mounting untrusted guest filesystems; `overlayfs` lacks crash-consistent live snapshots and atomic upper-to-lower commits (violating §4 #4).
- **Accepted cost:** Raw `virtio-blk` DB images on Btrfs (`exclusive` mode) incur CoW-on-CoW write amplification/fragmentation under heavy random writes (`chattr +C` disables data checksums and still triggers CoW once snapshotted). Acceptable for Stage 1–2; keep behind a narrow 5-op storage interface so `dm-thin` or ZFS can back heavy DB volumes in Stage 3.

## 3. Formal Verification Toolchain

Section 4 covers two distinct proof jobs: **Job A (§4 #1–4)** — unbounded policy, graph, lease, and crash invariants (non-interference, ADR-0002 monotone graph taint, ADR-0001 lease/CAS exclusivity, A/B crash atomicity) — and **Job B (§4 #5)** — Rust implementation contracts (`requires`/`ensures`, memory/panic freedom) on native Layer 1 components.

| Option | Job A (§4 #1–4 System / Policy) | Job B (§4 #5 Rust Code) | Maturity & AI Ergonomics | Offline `nix flake check` & GitHub Actions (`x86_64-linux`) |
| :--- | :--- | :--- | :--- | :--- |
| **Lean 4 (Stage 0–1) + Verus (Stage 1b/2)** | **Unbounded** universal proofs (`∀ spec, admit spec → Safe spec`) + executable Gatekeeper model | Deferred to **Verus** (Z3 SMT `requires`/`ensures`) once Rust Layer 1 exists | Both mature today; Lean 4 has strongest AI tactic/type-error loop (`simp`/`omega`/`decide`) | `pkgs.lean4` binary-cached on `cache.nixos.org`; `lean -DwarningAsError=true` runs offline in ~1–2 s (rejects `sorry`) |
| **TLA+ / TLC** | **Bounded** finite-state model checking; push-button counterexample traces for #3/#4 | None (spec-only) | Very mature; untyped sets make vacuous specs easy | `pkgs.tlaplus` binary-cached; offline via `tlc -metadir "$TMPDIR"` (JVM closure) |
| **Verus / Kani only (Day 1)** | Verus: unbounded SMT; Kani (CBMC): bounded bit-level (chokes on graph/collection traversals) | Direct on Rust code (zero model-to-code gap) | Mature for Rust; smaller AI corpus & heavier annotation burden for abstract crash models | **Neither is in official `nixpkgs`**; needs custom nightly `rustc-dev` overlay or binary wrapper |

- **Why Lean 4 first (Stage 0–1):** `pkgs.lean4` is natively cached in `nixpkgs/nixos-unstable` and checks pure `Init`-only proofs offline inside `nix flake check` and GitHub Actions `ubuntu-latest` via `lean -DwarningAsError=true` (enforcing §8 Rule 6 by failing CI on any `sorry`). It proves unbounded soundness across *all* specs, graphs, and volume counts rather than small finite instances.
- **Why defer Verus to Stage 1b/2 (over Kani):** Neither Verus nor Kani is packaged in official `nixpkgs`; adding custom nightly `rustc-dev` overlays in Stage 0 before Rust code exists creates brittle CI maintenance drag. Once Layer 1 Rust components land, **Verus** (unbounded Z3 SMT `requires`/`ensures`) fits Rattle-style contracts (§4 #5) better than **Kani** (bounded CBMC, kept optional for narrow `unsafe`/FFI framing checks).
- **Why not TLA+ as primary:** Finite-state bounds cannot prove universal Gatekeeper soundness over arbitrary workspace graphs. Keep `pkgs.tlaplus` optional in Stage 2 *only* if push-button crash-interleaving traces (#4) add value—do not carry two checkers in Stage 0.
- **Accepted cost:** Model-to-code gap between Lean 4 and the Rust Gatekeeper during Stage 1; mitigated by keeping the Rust decision core tiny (~150 LOC) and running shared JSON differential tests in `nix flake check` until Verus verifies the Rust code directly.

## 4. `SystemSpec` Representation

| Option | Gatekeeper TCB & Parsing | Canonical `spec_hash` (ADR-0002) | Direct Formal Link | Human & AI Ergonomics |
| :--- | :--- | :--- | :--- | :--- |
| **Canonical JSON IR + Typed Rust ADTs** | Tiny TCB: `serde` (`deny_unknown_fields`), zero embedded interpreter | Deterministic canonical JSON (sorted keys / RFC 8785) hashed directly for `OverrideGrant` | 1-to-1 ADT parity with Lean 4 inductive types & future Verus specs | Native for Nix (`builtins.toJSON`) & Layer 3 AI; verbose to hand-edit |
| **JSON Schema (standalone)** | Extra validator engine needed on top of Rust structs | Same JSON bytes, separate schema doc | Structural predicates only; no algebraic types or semantic invariants (drift risk) | Great IDE/LLM structured-output hints; best **generated off-host** from Rust ADTs |
| **CUE (off-host → JSON)** | Still needs JSON wire IR at Gatekeeper (cannot embed Go CUE runtime in PID 1) | Computed post-export (`cue export`) | Duplicates schema outside Rust/Lean (drift risk without codegen) | Strong human defaults/lattice checks; extra Go toolchain & language |
| **Nickel (off-host → JSON)** | Still needs JSON wire IR at Gatekeeper (cannot embed Turing-complete VM in PID 1) | Computed post-export (`nickel export`) | Duplicates schema; Turing-completeness unsafe for untrusted AI specs | Nice functional ergonomics for Nix users; extra runtime & language sprawl |

- **Why Canonical JSON IR + Typed Rust ADTs:** Layer 1's Gatekeeper lives inside the verified TCB—embedding a Go CUE runtime or Turing-complete Nickel evaluator in PID 1 is unacceptable, so every option converges on a closed wire IR at the Gatekeeper edge anyway.
- **Single source of truth:** Closed Rust ADTs (`VolumeSpec`, `WorkspaceReq`, `EgressClass`, `MountMode`, matching ADR-0001/0002) deserialized from canonical JSON (`#[serde(deny_unknown_fields)]`) give deterministic `spec_hash` binding for `OverrideGrant`, 1-to-1 structural parity with Lean 4, zero third-DSL drift, and native compatibility with off-host Nix (`builtins.toJSON`) and untrusted Layer 3 AI planners. Export **JSON Schema** strictly off-host (e.g., via `schemars`) as an editor/AI hint—never trusted by Gatekeeper.
- **Accepted cost:** Hand-editing raw JSON lacks comments and composition; acceptable for tiny Stage 1 specs (<60 lines), and any human authoring frontend (Nix, TOML, CUE) can compile down to canonical JSON strictly off-host later with zero Layer 1 changes.

## Consequences & Swap Cost

| Pick | Isolation Boundary in Layer 1 | Swap Cost & Trigger |
| :--- | :--- | :--- |
| **MicroVM Runner** | Thin Supervisor launcher interface (`boot_box`, `attach_vsock`, `stop_box`) | **Low** to another `virtiofs`+`vsock` VMM; **Moderate** to Firecracker (needs block-diff helper to replace `virtiofs`) |
| **CoW Storage** | Narrow 5-op State Manager interface (`snapshot_ro`, `branch_rw`, `seal_ro`, `diff`, `cas_head`) | **Low** to add `dm-thin` or ZFS (even per-mode for heavy `exclusive` DB volumes in Stage 3) |
| **Formal Verification** | Modular `.lean` specs under `proofs/` + differential test fixtures | **Additive** when introducing Verus in Stage 1b/2; **Low** to swap Lean→TLA+ in Stage 1, **High** after Stage 2 |
| **`SystemSpec` Format** | Canonical JSON wire IR at Gatekeeper boundary | **Near-zero** to add an off-host CUE/Nickel/Nix authoring frontend later |

## Human Decision Needed

1. **MicroVM:** Approve **Cloud Hypervisor + `virtiofsd`** (safe host-side `virtiofs` diffs + unmodified Nixpkgs `bzImage` boot, accepting per-share `virtiofsd` + supervisor sandboxing), or prefer **Firecracker**'s smaller TCB despite losing `virtiofs`?
2. **Storage:** Approve **Btrfs** for Stage 1–2 (accepting CoW-on-CoW DB write amplification on `exclusive` raw images until Stage 3), or pay **ZFS**'s out-of-tree kernel module and ARC RAM cost upfront?
3. **Verification:** Approve **Lean 4** (`pkgs.lean4`) for Stage 0–1 (§4 #1–4) with **Verus** deferred to Stage 1b/2 (#5), or prefer **TLA+/TLC** as the Stage 0/1 model checker?
4. **`SystemSpec`:** Approve **Canonical JSON IR + Typed Rust ADTs** (zero extra DSL in Stage 0–1, off-host frontend/JSON Schema export optional), or mandate **CUE** off-host from Day 1?
