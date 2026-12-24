## What changed & why
<!-- 3–5 concise plain-English bullets. Explain any OS or formal-methods jargon introduced. -->
-

## Exact verification run
<!-- Exact commands and observed pass/fail output for tests, linters, and formal proofs. -->
```sh
nix flake check --print-build-logs
```

## Trade-offs / shortcuts
<!-- Explicitly flag anything deferred, provisional, rough, or tricky. -->
-

## Review map
<!-- Top 2–3 files or functions to inspect first (~5–10 minute human review). -->
1.

## Checklist
- [ ] Non-generated diff is ≤ 300–400 lines (excluding lockfiles/fixtures)
- [ ] All checks/tests/proofs pass via `nix flake check --print-build-logs` without weakened invariants or stubs
- [ ] Respects `functional-os-model.md` §5 Hard Non-Goals
- [ ] Uses native/declarative checks & config (no ad-hoc bash scripts, heredocs, or `grep` glue)
- [ ] Any open architectural decision has an approved ADR in `docs/adr/`
