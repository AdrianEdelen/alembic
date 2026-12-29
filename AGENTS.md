# Alembic Agent Operating Rules

Architecture, invariants, and non-goals live in [`DESIGN.md`](./DESIGN.md) (single source of truth). Contributor workflow rules live in [`CONTRIBUTING.md`](./CONTRIBUTING.md). Do not duplicate design prose here.

## Hard Non-Goals (Stage 0–2)

From [`DESIGN.md`](./DESIGN.md):

- **No custom kernel or hardware drivers.** Stage 0–2 target Linux + KVM + CoW FS only.
- **No premature seL4/LionsOS abstraction.** Keep Layer 1 small, without a dual-backend abstraction layer on Day 1.
- **No desktop GUI, Wayland forwarding, or GPU sharing.** Headless runtime and workspace workflows first.
- **No NixOS `services.*` modules or `systemd` inside Linux FFI boxes.** Pull `pkgs.*` packages only, launched via the tiny guest shim.
- **No typed config generator library for upstream apps.** Keep the OS contract strictly at the box boundary (state volumes, pipes, secrets, raw config payload).

## Engineering & Documentation Hygiene

- **Keep the repo focused on code and minimal operational docs.** Decision records, assumption audits, rejected alternatives, and rough step-by-step walkthroughs belong out of repo (not committed as prose docs or numbered ADR trees).
- **Write minimal, high-signal comments.** Explain non-obvious invariants or edge cases only; omit narrating comments and duplicate module lists.
- **Reuse existing code before writing new code.** Check workspace crates and shared helpers first; avoid duplicating utilities, lock helpers, or test harnesses.
- **Keep prose dry and technical.** Avoid marketing language, filler headings, boilerplate summaries, or internal workflow jargon.
- **Use disciplined git commits.** Work on focused feature branches (never commit directly to `main`). Group changes into logical, self-contained commits that can be reviewed or cherry-picked independently—neither mega-dumps nor trivial churn.
- **Verify integration contracts with realistic artifacts, not only toy stand-ins.** Do not treat a format, protocol, or runtime path as proven when tested only against minimal static test fixtures; exercise real upstream workloads through the actual user-facing entrypoint to expose linking, environment, and packaging seams.
- **Review the user and distribution boundary alongside the TCB.** Architecture and security reviews must also examine host setup assumptions, packaging coupling, and daily workflow ergonomics—not only core isolation invariants.

## Key Rules

- Discuss structural design changes in an issue or PR before implementing.
- Complete [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md) on every PR.
- Never delete/skip failing tests, weaken formal invariants, add `sorry`, or introduce `unsafe`/`todo!()` to force green CI.
- Prefer native/declarative checks and config over ad-hoc shell scripts or `grep` glue inside `flake.nix`.

## Local Verification

```sh
nix fmt
nix flake check --print-build-logs
```
