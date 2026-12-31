# Changelog

## [0.1.0] - Unreleased

Initial host-installable Linux capability runtime release (alongside the frozen AlembicOS QEMU prototype).

### Host Runtime (`alembicd`, `alembicctl`, `alembic-mcp`)
- Split `alembic` runtime cleanly from `ab-boot` / AlembicOS (Option 3A/3B): `appliance-init` supervises stock `alembicd` unmodified and isolates OS updates on `/run/alembic/os-update.sock`.
- Added interactive Planner Box (`alembicctl agent`) with host raw-mode `termios`, RAII restoration, `TIOCGWINSZ`/`SIGWINCH` resize forwarding over vsock, `PtySanitizer` escape stripping, and `AF_VSOCK` bridge to `planner.sock`.
- Added socket-streamed `volumes import` (with `.gitignore`/exclude filters and byte/entry caps) and `volumes export`, preserving safe intra-volume relative symlinks symmetrically while rejecting escaping/looping symlinks, FIFOs, devices, and setuid bits.
- Added `alembicctl diff`, `commit`, `rewind`, `discard`, `secret list|set|rm`, `image pull|ls|rm`, and `alembicd doctor` (including loopback Btrfs sparse-overcommit free-space warnings).
- Added full OCI image lifecycle: disk-backed streaming SHA-256 blob downloads, content-addressed RO layer caching, concurrent pull locking, Bearer 401 token refresh, sanitized `oci-meta.json` execution in `guest-shim`, and `image rm` unreferenced layer GC.
- Added minimal `#![forbid(unsafe_code)]` MCP server (`alembic-mcp`) speaking strictly to `planner.sock`.
- Hardened `egress-proxy` for streaming LLM workloads: incremental 8 KiB SSE flushing, configurable idle-read timeout (`120s` default), strict bounded chunked request relay, and host-side auth-header injection keeping raw API keys out of guest memory.
- Shipped declarative `packaging/systemd/` units and `nixosModules.alembicd` with `Delegate=yes`, `ProtectHome=yes`, `0o660 root:alembic` operator socket, dedicated `alembic-planner` UID, optional loopback Btrfs `-O squota` mount (`RequiresMountsFor=/var/lib/alembic` + `--driver btrfs`), and configurable resource/timeout options.

### Formal Verification & Security Hardening
- Merged `catalog.json` and `host_policy.json` into a single atomic `state.json` store under `state.lock` to prevent cross-file crash split-brain.
- Replaced bespoke HTTP/1.1, tar, and gzip parsers with audited crates (`httparse`, `http`, `rustls`, `tar`, `flate2`), removed unused `oci-fetcher` deps, disabled the `tar` `xattr` feature and unpacks entries directly without xattrs, and isolated `rcgen` to `dev-dependencies`.
- Synced `proofs/StateMachine.lean` (`ownerSession`, `sealRo` taint propagation, `deleteSnapshot` pinning safety) and `proofs/Gatekeeper.lean` (`SessionGrant`, `planner_taint_monotone`, `planner_taint_blocks_cross_domain_bridge`, `agent_session_start_blocks_sensitive_untrusted_online`) with `0 sorry` and `-DwarningAsError=true`, verified by `alembic-fuzz-diff` (`gatekeeper-diff`, `state-btrfs-diff`, `ab-boot-diff`).
- Added deterministic property/fuzz suites for `PtySanitizer`, `http1`/`egress-proxy` (SSRF/DNS-rebinding/IPv4-mapped IPv6/smuggling), `oci-fetcher` tar unpacking, and `state-btrfs` crash/interruption matrices.
- Split overgrown crate modules, retired legacy direct-disk CLI binary, eliminated all `#[allow(clippy::too_many_arguments)]` suppressions, and tightened `unsafe` syscall wrappers with `// SAFETY:` invariants.
- Added live KVM Workflow 8 (`alembic-verify workflows`) exercising a vendor-neutral open-harness OCI workload (full-screen TUI + resize, chunked SSE over auth-injected proxy, `alembic-mcp` offline worker delegation, diff/commit/export, and `image rm` GC).
- Resolved blind 2-round panel-review P0/P1 findings: unambiguous `d` = Discard prompt (literal `declassify` required), diff filename sanitization + extra Bidi stripping, `DelegateSubgroup=init.scope` + aligned `doctor` `cgroup_strict`/no-internal-processes/identity checks, `test-hooks` red-team suites in `nix flake check`, per-session worker cancellation on revoke/expiry, bounded PTY stdin channel, daemon singleton lock, persist-before-delete in `state-btrfs`, `SecretSet` overwrite protection, OCI `snap0_id` collision recovery + resolved digest pinning + pinned GC cache retention + `connect_timeout` + `https -> http` auth stripping, and trimmed `image_list` from `alembic-mcp`.

### Performance & Benchmarks
Measured via `alembic-verify bench --runs 5` on `/dev/kvm` (parallelized `virtiofsd` startup, adaptive readiness polling, pre-split linear globstar matching, reusable transfer/diff buffers, kernel `(dev, ino)` fast-path, `MAX_DIFF_ENTRIES = 100_000`, default `pids_max = 128`, `agent_memory_mib = 512`, `fetcher_memory_mib = 512`):

| Metric | 8k files (before) | 8k files (after) | 20k files (after) |
| :--- | :--- | :--- | :--- |
| MicroVM cold-start (`run -- true`, p50) | `802.2ms` | `729.3ms` (`-9.1%`) | `721.5ms` |
| `import` throughput | `21,861 entries/s` (`371.0ms`) | `23,441 entries/s` (`346.0ms`, `+7.2%`) | `23,735 entries/s` (`847.3ms`) |
| `diff` (`changed=2`) | `235.5ms` | `226.8ms` (`-3.7%`) | `576.2ms` |
| `export` | `245.6ms` | `238.3ms` (`-3.0%`) | `571.5ms` |
| Peak RSS | `11.0 MiB` | `11.1 MiB` | `18.8 MiB` |
