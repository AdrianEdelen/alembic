# Alembic Agent Operating Rules

Architecture, invariants, and non-goals live in [`DESIGN.md`](./DESIGN.md) (single source of truth). Contributor workflow rules live in [`CONTRIBUTING.md`](./CONTRIBUTING.md). Do not duplicate design prose here.

## Hard Non-Goals (Stage 0–2)

From [`DESIGN.md`](./DESIGN.md):

- **No custom kernel or hardware drivers.** Stage 0–2 target Linux + KVM + CoW FS only.
- **No premature seL4/LionsOS abstraction.** Keep Layer 1 small, without a dual-backend abstraction layer on Day 1.
- **No desktop GUI, Wayland forwarding, or GPU sharing.** Headless runtime and workspace workflows first.
- **No NixOS `services.*` modules or `systemd` inside Linux FFI boxes.** Pull `pkgs.*` packages only, launched via the tiny guest shim.
- **No typed config generator library for upstream apps.** Keep the OS contract strictly at the box boundary (state volumes, pipes, secrets, raw config payload).

## Key Rules

- Work on focused feature branches; never commit directly to `main`. Keep non-generated PR diffs ≤ 300–400 lines.
- Discuss structural design changes in an issue or PR before implementing.
- Complete [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md) on every PR.
- Never delete/skip failing tests, weaken formal invariants, add `sorry`, or introduce `unsafe`/`todo!()` to force green CI.
- Prefer native/declarative checks and config over ad-hoc shell scripts or `grep` glue inside `flake.nix`.

## Local Verification

```sh
nix fmt
nix flake check --print-build-logs
```
