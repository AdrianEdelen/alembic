# PureOS Agent Operating Rules

Architecture and stage goals live in [`functional-os-model.md`](./functional-os-model.md) (single source of truth) and approved ADRs under `docs/adr/`. Do not duplicate design prose here.

## Hard Non-Goals (Stage 0–2)

From [`functional-os-model.md` §5](./functional-os-model.md):

- **No custom kernel or hardware drivers.** Stage 0–2 target Linux + KVM + CoW FS only.
- **No premature seL4/LionsOS abstraction.** Keep Layer 1 small, without a dual-backend abstraction layer on Day 1.
- **No desktop GUI, Wayland forwarding, or GPU sharing.** Headless server and workspace workflows first.
- **No NixOS `services.*` modules or `systemd` inside Linux FFI boxes.** Pull `pkgs.*` packages only, launched via the tiny guest shim.
- **No typed config generator library for upstream apps.** Keep the OS contract strictly at the box boundary (state volumes, pipes, secrets, raw config payload).

## Swarm & Contributor Rules

From [`functional-os-model.md` §8](./functional-os-model.md):

1. **PR-based flow only; human merges everything.** Work on focused feature branches. Never commit to or merge directly into `main`.
2. **Small, single-concern PRs.** Keep non-generated diffs ≤ 300–400 lines (excluding lockfiles/fixtures). Split vertically.
3. **Strict WIP cap (1–2 open PRs).** Do not stack speculative PRs past 2 open PRs awaiting review; pause at exit gates.
4. **ADR before code.** Never silently commit to an open architectural choice (`functional-os-model.md` §6 or new structural forks). Open a ~1-page ADR in `docs/adr/` first and wait for human sign-off.
5. **Plain-English PR brief.** Every PR must complete [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md) (what/why, exact verification run, trade-offs/shortcuts, review map).
6. **Hard verification integrity.** Never delete or skip a failing test, weaken a formal invariant, stub out isolation checks, or sneak in `unsafe`/`todo!()` to force green CI. If a proof or check is stuck, stop and escalate.
7. **Suckless simplicity.** Prefer small, boring, readable code over premature traits, frameworks, or abstractions.
8. **Native & declarative over ad-hoc shell scripts.** Do not embed shell logic, heredoc file generators, `find`/`grep` wrappers, or glue scripts inside `flake.nix` checks or tooling when native tool features (`nixfmt-tree`, `cargo test`, Lean kernel checks/fixtures) or declarative config can do the job directly.

## Local Verification

Run before opening or updating any PR:

```sh
nix flake check --print-build-logs
```

Format Nix files with `nix fmt`.
