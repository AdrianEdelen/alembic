# Alembic

Capability-based isolation runtime for running untrusted AI agents and tasks on Linux. Uses a small Rust + Lean 4 policy core, zero-NIC Cloud Hypervisor microVMs, and copy-on-write state volumes. Architecture guide: [alembic.voidmethod.dev](https://alembic.voidmethod.dev).

- **Alembic** is the host-installable Linux capability runtime (`alembicd` + `alembicctl`) for Fedora, NixOS, Ubuntu, or any `x86_64-linux` host with `/dev/kvm`.
- **AlembicOS** is the minimal bootable appliance packaging built on the same Layer 1 core (frozen as a headless QEMU prototype while host runtime workflows mature).

## Status

Early experimental headless prototype — not production-hardened. No desktop GUI or bundled AI agent. See [DESIGN.md](./DESIGN.md) for invariants and known gaps, and [SECURITY.md](./SECURITY.md) for reporting and threat-model boundaries.

## Prerequisites

- `x86_64-linux` with `/dev/kvm`
- Nix with flakes enabled

## Verification & Run

```sh
nix flake check --print-build-logs                        # format, lint, Lean 4 proofs, diff fuzzers, crates, initramfs
nix run .#alembic -- demo --root /tmp/alembic-demo --driver dir
nix run .#appliance-qemu-test                             # 5-boot AlembicOS QEMU suite
nix run .#alembic-verify -- redteam --root /tmp/alembic-rt --driver dir
nix run .#alembic-verify -- m1-verify --root /tmp/alembic-m1
nix run .#alembic-verify -- m2-verify --root /tmp/alembic-m2 --driver dir
nix run .#alembic-verify -- oci-verify --root /tmp/alembic-oci --driver dir
nix run .#alembicctl -- --help
```

## Documentation

- [`DESIGN.md`](./DESIGN.md) — Architecture, primitives, trust boundaries, formal scope, and known gaps
- [`CONTRIBUTING.md`](./CONTRIBUTING.md) — Workflow and verification rules
- [`SECURITY.md`](./SECURITY.md) — Vulnerability reporting and prototype limits

## License

[GNU Affero General Public License v3.0 or later](./LICENSE) (`AGPL-3.0-or-later`).
