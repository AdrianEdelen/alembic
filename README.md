# Alembic

Capability-based isolation runtime for untrusted AI agents and tasks on Linux, built around a small Rust + Lean 4 policy core, zero-NIC Cloud Hypervisor microVMs, and copy-on-write state volumes. Architecture guide: [alembic.voidmethod.dev](https://alembic.voidmethod.dev).

- **Alembic** is the host-installable Linux runtime (policy gatekeeper, ephemeral microVMs, CoW branch/diff/commit workflow).
- **AlembicOS** is the minimal bootable appliance packaging built on the same Layer 1 core (currently frozen as a headless QEMU prototype while host runtime workflows mature).

## Status & Limitations

**Early experimental headless prototype — not production-hardened.**

- **No bundled AI agent or planner.** You bring your own agent/CLI/script to run inside a microVM.
- **No host daemon (`alembicd`) yet.** The Control API currently runs inside the QEMU appliance (`appliance-init`), and `alembicctl run` fails closed on non-`none` egress while host-side daemon wiring is built out.
- **Prototype parsers pending replacement.** `egress-proxy`, `ingress-proxy`, and `oci-fetcher` currently use bespoke HTTP/tar parsing slated to be replaced by audited crates (`hyper`, `rustls`, `tar`, `flate2`).
- **Dev signing seed in appliance image.** `nix/appliance-image.nix` embeds a deterministic test Ed25519 key for QEMU verification only; see [SECURITY.md](./SECURITY.md).
- **Headless only.** No desktop GUI, Wayland forwarding, or GPU sharing yet.

## Prerequisites

- `x86_64-linux`
- Nix with flakes enabled
- `/dev/kvm` access for live microVM and QEMU runs

## Quick Start

```sh
nix flake check --print-build-logs                        # fmt, deadnix, statix, Lean 4 proofs, diff checks, all crates & initramfs
nix run .#alembic -- demo --root /tmp/alembic-demo --driver dir
nix run .#appliance-qemu-test                             # 5-boot QEMU appliance suite (cgroups, non-root guest, squota, rollback, confirm)
nix run .#alembic-verify -- redteam --root /tmp/alembic-rt --driver dir
nix run .#alembic-verify -- m1-verify --root /tmp/alembic-m1
nix run .#alembic-verify -- m2-verify --root /tmp/alembic-m2 --driver dir
nix run .#alembic-verify -- oci-verify --root /tmp/alembic-oci --driver dir
nix run .#alembicctl -- --help
```

## Repository Map

**Layer 1 TCB (11 crates):**
- `crates/gatekeeper` — Policy engine, `HostPolicy`/`HostPolicyStore`, `validate_id`, Ed25519 override checks
- `crates/state-btrfs` — CoW `StateManager`, `O_NOFOLLOW` diffs, hostile/chained-symlink scans, `squota`, `rewind_volume`, live-branch locks
- `crates/ab-boot` — Ed25519-signed A/B `GenerationMeta`, monotonic `security_version` floor, atomic `BootStore`
- `crates/secret-broker` — ChaCha20-Poly1305 AEAD vault, verified `/dev/shm` RO secret injection, RAII zero-wipe
- `crates/vmm` — Zero-NIC Cloud Hypervisor + UID-squashed `virtiofsd` launcher, `cgroup v2` controller
- `crates/guest-shim` — Minimal guest PID 1 dropping all 41 caps to `65534:65534`, `AF_VSOCK` bridges (`SOCK_CLOEXEC`)
- `crates/egress-proxy` — Host L7 allowlist egress proxy (proxy-side DNS, SSRF/redirect/CL.0 guards)
- `crates/ingress-proxy` — Layer 2 HTTP/1.1 → default-deny `AF_VSOCK` reverse proxy
- `crates/control-api` — Tiered `Operator`/`Planner` Unix-socket JSON-RPC API (`SO_PEERCRED` + `HostPolicy`)
- `crates/appliance-init` — Pure-Rust PID 1 booting `/dev/vda` Btrfs (`-O squota`), cgroups, signed A/B slots, Control API
- `crates/alembic` — Layer 1 supervisor CLI (`demo`, `check`, `run-workspace`, `shell`, `headless`)

**Layer 2/3 Prototypes:**
- `crates/alembicctl` — GUI-wrappable workstation CLI (`--json`: `status`, `volumes`, `label`, `run`, `discard`, `rewind`, `update`, `override`)
- `crates/oci-fetcher` — Zero-NIC upstream OCI v2 Fetcher Box + `ustar` unpacker (`test_registry` gated behind `test-hooks`)

**Verification & Formal Proofs:**
- `crates/alembic-verify` — Off-TCB verification binaries (`alembic-verify`, `alembic-fuzz-diff`, `alembic-appliance-selftest`)
- `proofs/` — Lean 4 (`0 sorry`, `-DwarningAsError=true`): `Gatekeeper.lean`, `StateMachine.lean`, `AbBoot.lean`, `JsonUtil.lean`
- `nix/` — Declarative `pkgs.makeModulesClosure` initramfs, FFI images, and 5-boot appliance QEMU test

## Documentation

- [`DESIGN.md`](./DESIGN.md) — Architecture, primitives, trust boundaries, formal scope, and known gaps
- [`CONTRIBUTING.md`](./CONTRIBUTING.md) — Contributor workflow and verification rules
- [`SECURITY.md`](./SECURITY.md) — Vulnerability reporting and prototype threat-model boundaries

## License

Licensed under the [GNU Affero General Public License v3.0 or later](./LICENSE) (`AGPL-3.0-or-later`).
