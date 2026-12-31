# Alembic

Capability-based isolation runtime for running untrusted AI agents and tasks on Linux. Uses a small Rust + Lean 4 policy core, zero-NIC Cloud Hypervisor microVMs, and copy-on-write state volumes. Architecture guide: [alembic.voidmethod.dev](https://alembic.voidmethod.dev).

- **Alembic** is the host-installable Linux capability runtime (`alembicd`, `alembicctl`, `alembic-mcp`) for Fedora, NixOS, Ubuntu, or any `x86_64-linux` host with `/dev/kvm`.
- **AlembicOS** is the minimal bootable appliance packaging built on the same Layer 1 core (frozen as a headless QEMU prototype while host runtime workflows mature).

## Status

`v0.1.0` experimental headless prototype — not yet externally audited or production-hardened. No desktop GUI or bundled AI agent. See [DESIGN.md](./DESIGN.md) for invariants and known gaps, [CHANGELOG.md](./CHANGELOG.md) for release notes, and [SECURITY.md](./SECURITY.md) for reporting and threat-model boundaries.

## Prerequisites

- `x86_64-linux` with `/dev/kvm`
- Nix with flakes enabled (or `cloud-hypervisor`, `virtiofsd`, and `btrfs-progs` for host systemd installs)

## Host Runtime Quickstart

Check host readiness, then start `alembicd` for local development (auto-detects Btrfs or falls back to directory CoW copies):

```sh
nix run .#alembicd -- doctor --root /tmp/alembic
nix run .#alembicd -- --root /tmp/alembic --operator-sock /tmp/alembic/control.sock --planner-sock /tmp/alembic/planner.sock --dev-same-uid-planner
```

In another terminal, initialize a volume, import a repo, pull an upstream OCI image, run an isolated command or interactive Planner Box, and review changes before committing:

```sh
export ALEMBIC_CONTROL_SOCK=/tmp/alembic/control.sock
nix run .#alembicctl -- volumes init repo --mode branchable --sensitivity sensitive --integrity trusted
nix run .#alembicctl -- volumes import repo ./my-repo
nix run .#alembicctl -- image pull docker.io/library/python:3.12-slim --name py312

# One-shot sandboxed command (interactive diff -> Keep / Discard):
nix run .#alembicctl -- run --volume repo --rootfs py312 -- python3 -c "print('isolated')"

# Or inspect / commit / export an existing uncommitted branch explicitly:
nix run .#alembicctl -- diff <branch-id>
nix run .#alembicctl -- commit repo <branch-id>
nix run .#alembicctl -- volumes export repo ./my-repo-out

# Interactive non-bypassable Planner Box (PTY + AF_VSOCK -> planner.sock):
nix run .#alembicctl -- agent --volume repo --rootfs py312 --egress none
```

For advisory MCP integration over `planner.sock`, run `nix run .#alembic-mcp -- --socket /run/alembic/planner.sock`.

## Host Installation

- **NixOS:** Import `nixosModules.alembicd` from this flake and set `services.alembic.enable = true;` (optional `services.alembic.loopbackBtrfs.enable = true;` provisions a sparse `-O squota` Btrfs image with fail-closed `RequiresMountsFor=/var/lib/alembic` + `--driver btrfs`).
- **systemd (Fedora/Ubuntu/etc.):** Install units and example config from [`packaging/systemd/`](./packaging/systemd/) (`alembicd.service`, `sysusers-alembic.conf`, `alembicd.json.example`, and optional `alembic-loopback-init.service` + `var-lib-alembic.mount`).

## Verification & Demos

```sh
nix flake check --print-build-logs                        # format, lint, Lean 4 proofs, diff fuzzers, crates, initramfs, module eval
nix run .#alembic-verify -- demo --root /tmp/alembic-demo --driver dir
nix run .#alembic-verify -- redteam --root /tmp/alembic-rt --driver dir
nix run .#alembic-verify -- m1-verify --root /tmp/alembic-m1
nix run .#alembic-verify -- m2-verify --root /tmp/alembic-m2 --driver dir
nix run .#alembic-verify -- oci-verify --root /tmp/alembic-oci --driver dir
nix run .#alembic-verify -- workflows --root /tmp/alembic-wf --driver dir
nix run .#alembic-verify -- bench --root /tmp/alembic-bench --runs 5 --files 8000
nix run .#alembicd-runtime-qemu-test                      # standalone alembicd cgroup + loopback Btrfs squota test
nix run .#appliance-qemu-test                             # 5-boot AlembicOS QEMU suite
```

## Documentation

- [`DESIGN.md`](./DESIGN.md) — Architecture, primitives, trust boundaries, formal scope, and post-v0.1.0 gaps
- [`CHANGELOG.md`](./CHANGELOG.md) — Release notes and measured v0.1.0 benchmarks
- [`CONTRIBUTING.md`](./CONTRIBUTING.md) — Workflow and verification rules
- [`SECURITY.md`](./SECURITY.md) — Vulnerability reporting and threat-model boundaries

## License

[GNU Affero General Public License v3.0 or later](./LICENSE) (`AGPL-3.0-or-later`).
