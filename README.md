# Alembic

Capability-based isolation runtime for running untrusted AI agents and tasks on Linux. Uses a small Rust + Lean 4 policy core, zero-NIC Cloud Hypervisor microVMs, and copy-on-write state volumes. Architecture guide: [alembic.voidmethod.dev](https://alembic.voidmethod.dev).

- **Alembic** is the host-installable Linux capability runtime (`alembicd` + `alembicctl`) for Fedora, NixOS, Ubuntu, or any `x86_64-linux` host with `/dev/kvm`.
- **AlembicOS** is the minimal bootable appliance packaging built on the same Layer 1 core (frozen as a headless QEMU prototype while host runtime workflows mature).

## Status

Early experimental headless prototype — not production-hardened. No desktop GUI or bundled AI agent. See [DESIGN.md](./DESIGN.md) for invariants and known gaps, and [SECURITY.md](./SECURITY.md) for reporting and threat-model boundaries.

## Prerequisites

- `x86_64-linux` with `/dev/kvm`
- Nix with flakes enabled

## Host Runtime Quickstart

Start the host daemon (auto-detects Btrfs or falls back to directory CoW copies):

```sh
nix run .#alembicd -- --root /tmp/alembic --operator-sock /tmp/alembic/control.sock --planner-sock /tmp/alembic/planner.sock
```

In another terminal, initialize a volume, run a command in an isolated microVM, review the outside-in diff, and choose Keep or Discard:

```sh
export ALEMBIC_CONTROL_SOCK=/tmp/alembic/control.sock
nix run .#alembicctl -- volumes init repo --mode branchable --sensitivity sensitive --integrity trusted
nix run .#alembicctl -- run --volume repo -- sh -c 'echo patched > /var/lib/app/hello.txt'
```

## Verification & Demos

```sh
nix flake check --print-build-logs                        # format, lint, Lean 4 proofs, diff fuzzers, crates, initramfs
nix run .#alembic -- demo --root /tmp/alembic-demo --driver dir
nix run .#appliance-qemu-test                             # 5-boot AlembicOS QEMU suite
nix run .#alembic-verify -- redteam --root /tmp/alembic-rt --driver dir
nix run .#alembic-verify -- m1-verify --root /tmp/alembic-m1
nix run .#alembic-verify -- m2-verify --root /tmp/alembic-m2 --driver dir
nix run .#alembic-verify -- oci-verify --root /tmp/alembic-oci --driver dir
nix run .#alembic-verify -- workflows --root /tmp/alembic-wf --driver dir
```

## Documentation

- [`DESIGN.md`](./DESIGN.md) — Architecture, primitives, trust boundaries, formal scope, and known gaps
- [`CONTRIBUTING.md`](./CONTRIBUTING.md) — Workflow and verification rules
- [`SECURITY.md`](./SECURITY.md) — Vulnerability reporting and prototype limits

## License

[GNU Affero General Public License v3.0 or later](./LICENSE) (`AGPL-3.0-or-later`).
