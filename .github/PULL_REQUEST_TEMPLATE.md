## What changed & why
<!-- 3–5 concise bullets explaining what changed and any non-obvious OS or formal-methods terms. -->
-

## Verification
<!-- Exact commands and observed pass/fail output for tests, linters, and formal proofs. -->
```sh
nix flake check --print-build-logs
```

## Trade-offs / limitations
<!-- Explicitly flag anything deferred, provisional, rough, or tricky. -->
-

## Checklist
- [ ] Non-generated diff is ≤ 300–400 lines (excluding lockfiles/fixtures)
- [ ] All checks/tests/proofs pass via `nix flake check --print-build-logs` without weakened invariants or stubs
- [ ] Respects `DESIGN.md` hard non-goals
- [ ] Uses native/declarative checks & config (no ad-hoc bash scripts, heredocs, or `grep` glue)
- [ ] Follows [`CONTRIBUTING.md`](./CONTRIBUTING.md)
