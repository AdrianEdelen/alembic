# Security Policy

## Status

Alembic is an early experimental prototype. Do **not** deploy it in production or rely on it to protect real sensitive data yet.

## Reporting a Vulnerability

Please report security issues privately using GitHub Private Vulnerability Reporting on this repository (or by emailing the maintainer listed in the git commit history). Include reproduction steps and the commit hash you tested against.

## Known Prototype Limitations (Out of Scope for Advisories)

The following gaps are already documented and tracked in [DESIGN.md](./DESIGN.md):

- **Deterministic dev signing seed:** `nix/appliance-image.nix` uses a checked-in test Ed25519 key for local QEMU A/B boot testing only.
- **Bespoke prototype parsers:** `egress-proxy`, `ingress-proxy`, and `oci-fetcher` still use custom HTTP/1.1 and `ustar` parsers slated for replacement with audited crates (`hyper`, `rustls`, `tar`, `flate2`).
- **Local rollback resistance:** `boot_state.json` is verified against a pinned initramfs floor, but does not yet use hardware/TPM-backed monotonic anti-rollback counters.
- **Split metadata files:** `catalog.json` and `host_policy.json` are currently persisted as separate atomic JSON files rather than one transactional store.
