# Contributing to Alembic

Alembic keeps its trusted computing base small and auditable. Follow these rules for all changes:

## Workflow

1. **PR-based flow only.** Work on focused feature branches and open a pull request against `main` using [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md).
2. **Small, single-concern PRs.** Keep non-generated diffs ≤ 300–400 lines (excluding lockfiles and fixtures). Split larger changes vertically.
3. **Discuss structural changes first.** Discuss structural design changes in an issue or PR before implementing.
4. **Keep it simple.** Prefer small, boring, readable code over premature traits, frameworks, or abstraction layers.
5. **Native and declarative tooling.** Prefer native tool features (`nixfmt-tree`, `cargo test`, Lean kernel checks) and declarative config over ad-hoc bash scripts, heredocs, or `grep` glue inside `flake.nix` or tooling.

## Verification Integrity

- Never delete or skip a failing test, weaken a formal invariant, add `sorry` in Lean proofs, or introduce `unsafe` / `todo!()` to force green CI.
- Keep `#![forbid(unsafe_code)]` on all crates except the narrow, isolated OS-boundary syscall modules.
- If a proof or check is genuinely stuck, stop and report the blocker rather than bypassing the invariant.

## Local Verification

Run before opening or updating a PR:

```sh
nix fmt
nix flake check --print-build-logs
```

Prerequisites: `x86_64-linux`, Nix with flakes enabled, and `/dev/kvm` for live microVM / QEMU suites.

## Licensing

By contributing, you agree that your contributions will be licensed under the [GNU Affero General Public License v3.0 or later](./LICENSE) (`AGPL-3.0-or-later`).
