//! Tiny guest-side OCI image fetcher binary (`alembic-oci-fetch`) designed to run inside
//! an isolated zero-NIC Fetcher Box microVM.
//!
//! Usage:
//!   alembic-oci-fetch --image <registry/repo:tag> [--out <dir>] [--direct]
//!
//! Defaults to `--out /var/lib/app` and automatically honors `HTTP_PROXY` / `http_proxy`
//! injected by `alembic-guest-shim` when `egress_vsock` is configured.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use alembic_oci_fetcher::{FetchOptions, fetch_oci_image};

const DEFAULT_OUT_DIR: &str = "/var/lib/app";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("alembic-oci-fetch: error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut image: Option<String> = None;
    let mut out_dir = PathBuf::from(DEFAULT_OUT_DIR);
    let mut allow_direct = false;
    let mut resolve_only = false;
    let mut layer_start: usize = 0;
    let mut layer_end: Option<usize> = None;
    let mut argv_override: Vec<String> = Vec::new();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--image" => {
                image = Some(
                    args.next()
                        .ok_or_else(|| "missing value for --image".to_string())?,
                );
            }
            "--out" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for --out".to_string())?;
                out_dir = PathBuf::from(val);
            }
            "--direct" => {
                allow_direct = true;
            }
            "--resolve-only" => {
                resolve_only = true;
            }
            "--layer-start" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for --layer-start".to_string())?;
                layer_start = val
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --layer-start {val:?}: {e}"))?;
            }
            "--layer-end" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for --layer-end".to_string())?;
                layer_end = Some(
                    val.parse::<usize>()
                        .map_err(|e| format!("invalid --layer-end {val:?}: {e}"))?,
                );
            }
            "--argv" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for --argv".to_string())?;
                argv_override.push(val);
            }
            "-h" | "--help" => {
                println!(
                    "Usage: alembic-oci-fetch --image <registry/repo:tag> [--out <dir>] [--direct] [--resolve-only] [--layer-start <n>] [--layer-end <n>] [--argv <arg>...]"
                );
                return Ok(());
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }

    let image_ref =
        image.ok_or_else(|| "missing required --image <registry/repo:tag> argument".to_string())?;

    let mut options = FetchOptions::from_env();
    options.allow_direct = allow_direct;
    options.resolve_only = resolve_only;
    options.layer_start = layer_start;
    options.layer_end = layer_end;
    if !argv_override.is_empty() {
        options.argv_override = Some(argv_override);
    }

    let res = fetch_oci_image(&image_ref, &out_dir, &options).map_err(|e| e.to_string())?;
    println!(
        "alembic-oci-fetch: fetched {} -> {} (manifest=sha256:{}, layers={}, files={}, bytes={})",
        res.meta.image_ref,
        res.rootfs_dir.display(),
        res.meta.manifest_sha256,
        res.meta.layer_digests.len(),
        res.stats.files,
        res.stats.bytes
    );
    Ok(())
}
