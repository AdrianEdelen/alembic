# Security Policy

## Status

Alembic (`v0.1.0`) is an experimental pre-1.0 prototype. Do **not** deploy it in production or rely on it alone to protect irreplaceable data.

## Reporting a Vulnerability

Report security issues privately using GitHub Private Vulnerability Reporting on this repository (or by emailing the maintainer listed in the git commit history). Include reproduction steps and the commit hash you tested against.

## Verified vs. Unverified Boundaries

HTTP/1.1, TLS, tar, and gzip handling use audited crates (`httparse`, `http`, `rustls`, `tar`, `flate2`), and host policy and storage metadata are persisted together in a single atomic `state.json` store under `state.lock`.

Known prototype limitations (out of scope for advisories; tracked in [DESIGN.md](./DESIGN.md)):

- **Deterministic dev signing seed:** `nix/appliance-image.nix` uses a checked-in test Ed25519 key for local QEMU A/B boot testing only.
- **No hardware anti-rollback counters:** `boot_state.json` is verified against a pinned initramfs floor in the AlembicOS QEMU prototype, without TPM/UEFI Secure Boot monotonic counters.
- **Host-daemon opt-in boundary:** `alembicd` isolates delegated workloads launched through it, but ambient host processes running under the desktop UID remain outside its trust boundary (including access to `control.sock` for members of the `alembic` operator group) until AlembicOS.
