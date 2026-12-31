//! Adversarial and deterministic fuzz tests for `alembic_oci_fetcher::tar`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use alembic_oci_fetcher::{
    TarEntry, TarEntryKind, TarLimits, unpack_oci_tar_with_limits, write_ustar_archive,
};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alembic-tar-fuzz-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn pick(&mut self, max: usize) -> usize {
        (self.next_u64() as usize) % max
    }
}

fn write_tar_member(
    out: &mut Vec<u8>,
    name: &str,
    typeflag: u8,
    linkname: &str,
    mode: u32,
    body: &[u8],
) {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
    hdr[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    hdr[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = typeflag;
    let lb = linkname.as_bytes();
    hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let chksum: u32 = hdr.iter().map(|&b| b as u32).sum();
    hdr[148..156].copy_from_slice(format!("{chksum:06o}\0 ").as_bytes());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(body);
    let rem = body.len() % 512;
    if rem != 0 {
        out.extend(std::iter::repeat_n(0u8, 512 - rem));
    }
}

fn finish_tar(out: &mut Vec<u8>) {
    out.extend(std::iter::repeat_n(0u8, 1024));
}

fn pax_record(key: &str, val: &str) -> Vec<u8> {
    let body = format!("{key}={val}\n");
    let mut len = body.len() + 3;
    loop {
        let rec = format!("{len} {body}");
        if rec.len() == len {
            return rec.into_bytes();
        }
        len = rec.len();
    }
}

#[test]
fn tar_rejects_crafted_whiteouts_hardlinks_pax_and_chains() {
    let limits = TarLimits {
        max_files: 64,
        max_bytes: 128 * 1024,
        max_depth: 16,
    };

    // 1. Whiteout deleting sibling then re-creating cleanly succeeds.
    let root = TempDir::new("wh-ok");
    let dest = root.path().join("dest");
    fs::create_dir_all(&dest).unwrap();
    fs::write(dest.join("old.txt"), b"stale").unwrap();
    let archive = write_ustar_archive(&[
        TarEntry {
            path: ".wh.old.txt".into(),
            mode: 0o644,
            kind: TarEntryKind::File(Vec::new()),
        },
        TarEntry {
            path: "old.txt".into(),
            mode: 0o644,
            kind: TarEntryKind::File(b"fresh".to_vec()),
        },
    ])
    .unwrap();
    unpack_oci_tar_with_limits(archive.as_slice(), &dest, limits).unwrap();
    assert_eq!(fs::read(dest.join("old.txt")).unwrap(), b"fresh");

    // 2. Hostile whiteouts (.wh.. / .wh... / opaque through symlink dir) fail closed.
    for bad_wh in [".wh..", ".wh..."] {
        let d = TempDir::new("wh-bad");
        let t = write_ustar_archive(&[TarEntry {
            path: bad_wh.into(),
            mode: 0o644,
            kind: TarEntryKind::File(Vec::new()),
        }])
        .unwrap();
        assert!(
            unpack_oci_tar_with_limits(t.as_slice(), d.path(), limits).is_err(),
            "whiteout {bad_wh} must be rejected"
        );
    }
    {
        let d = TempDir::new("wh-sym");
        let outside = TempDir::new("wh-outside");
        fs::write(outside.path().join("keep.txt"), b"keep").unwrap();
        symlink(outside.path(), d.path().join("linkdir")).unwrap();
        let t = write_ustar_archive(&[TarEntry {
            path: "linkdir/.wh..wh..opq".into(),
            mode: 0o644,
            kind: TarEntryKind::File(Vec::new()),
        }])
        .unwrap();
        assert!(unpack_oci_tar_with_limits(t.as_slice(), d.path(), limits).is_err());
        assert!(outside.path().join("keep.txt").is_file());
    }

    // 3. Hardlink targeting outside root, symlink, or missing file fails closed.
    for (label, target) in [
        ("outside", "../../etc/passwd"),
        ("missing", "does-not-exist"),
    ] {
        let d = TempDir::new(label);
        let mut raw = Vec::new();
        write_tar_member(&mut raw, "hl", b'1', target, 0o644, &[]);
        finish_tar(&mut raw);
        assert!(
            unpack_oci_tar_with_limits(raw.as_slice(), d.path(), limits).is_err(),
            "hardlink {label} -> {target} must be rejected"
        );
    }
    {
        let d = TempDir::new("hl-sym");
        let mut raw = Vec::new();
        write_tar_member(&mut raw, "target.txt", b'0', "", 0o644, b"ok");
        write_tar_member(&mut raw, "sym", b'2', "target.txt", 0o777, &[]);
        write_tar_member(&mut raw, "hl", b'1', "sym", 0o644, &[]);
        finish_tar(&mut raw);
        assert!(unpack_oci_tar_with_limits(raw.as_slice(), d.path(), limits).is_err());
    }

    // 4. Chained relative symlink escape and symlink loop fail closed.
    {
        let d = TempDir::new("chain");
        let mut raw = Vec::new();
        write_tar_member(&mut raw, "a", b'5', "", 0o755, &[]);
        write_tar_member(&mut raw, "a/b", b'5', "", 0o755, &[]);
        write_tar_member(&mut raw, "a/b/up", b'2', "..", 0o777, &[]);
        write_tar_member(&mut raw, "esc", b'2', "a/b/up/../../etc/passwd", 0o777, &[]);
        finish_tar(&mut raw);
        assert!(unpack_oci_tar_with_limits(raw.as_slice(), d.path(), limits).is_err());
    }
    {
        let d = TempDir::new("loop");
        let mut raw = Vec::new();
        write_tar_member(&mut raw, "la", b'2', "lb", 0o777, &[]);
        write_tar_member(&mut raw, "lb", b'2', "la", 0o777, &[]);
        finish_tar(&mut raw);
        assert!(unpack_oci_tar_with_limits(raw.as_slice(), d.path(), limits).is_err());
    }

    // 5. PAX extended headers overriding path or linkpath must be rejected.
    for (key, val) in [
        ("path", "../../etc/passwd"),
        ("path", "/etc/passwd"),
        ("linkpath", "/etc/shadow"),
        ("linkpath", "../../escape"),
    ] {
        let d = TempDir::new("pax");
        let mut raw = Vec::new();
        let pax = pax_record(key, val);
        write_tar_member(&mut raw, "PaxHeaders/evil", b'x', "", 0o644, &pax);
        let tf = if key == "linkpath" { b'2' } else { b'0' };
        let body: &[u8] = if tf == b'0' { b"pwned" } else { b"" };
        write_tar_member(&mut raw, "safe.txt", tf, "ok", 0o644, body);
        finish_tar(&mut raw);
        assert!(
            unpack_oci_tar_with_limits(raw.as_slice(), d.path(), limits).is_err(),
            "PAX {key}={val} must be rejected"
        );
    }
}

#[test]
fn tar_rejects_gzip_compression_bomb() {
    let raw_tar = write_ustar_archive(&[TarEntry {
        path: "bomb.bin".into(),
        mode: 0o644,
        kind: TarEntryKind::File(vec![0u8; 2 * 1024 * 1024]),
    }])
    .unwrap();
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&raw_tar).unwrap();
    let gz = enc.finish().unwrap();
    assert!(gz.len() < 32 * 1024, "expected tight gzip bomb ratio");

    let d = TempDir::new("bomb");
    let dec = GzDecoder::new(gz.as_slice());
    let err = unpack_oci_tar_with_limits(
        dec,
        d.path(),
        TarLimits {
            max_files: 32,
            max_bytes: 64 * 1024,
            max_depth: 16,
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("limit") || err.to_string().contains("bytes"));
}

#[test]
fn tar_fuzz_mutated_streams_never_panic_or_escape_root() {
    let seed_tar = write_ustar_archive(&[
        TarEntry {
            path: "dir".into(),
            mode: 0o755,
            kind: TarEntryKind::Dir,
        },
        TarEntry {
            path: "dir/ok.txt".into(),
            mode: 0o644,
            kind: TarEntryKind::File(b"hello world".to_vec()),
        },
    ])
    .unwrap();
    let limits = TarLimits {
        max_files: 64,
        max_bytes: 64 * 1024,
        max_depth: 16,
    };

    let mut rng = Rng(0x7A12_F022_2026_0003);
    for _ in 0..300 {
        let mut buf = seed_tar.clone();
        let mutations = 1 + rng.pick(8);
        for _ in 0..mutations {
            if !buf.is_empty() {
                let idx = rng.pick(buf.len());
                buf[idx] = (rng.next_u64() & 0xFF) as u8;
            }
        }
        let d = TempDir::new("mut");
        let dest = d.path().join("root");
        fs::create_dir_all(&dest).unwrap();
        let sentinel = d.path().join("sentinel.txt");
        fs::write(&sentinel, b"intact").unwrap();
        let _ = unpack_oci_tar_with_limits(buf.as_slice(), &dest, limits);
        assert_eq!(fs::read(&sentinel).unwrap(), b"intact");
    }
}
