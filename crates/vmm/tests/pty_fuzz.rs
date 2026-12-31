//! Deterministic property and fuzz tests for `alembic_vmm::PtySanitizer`.

#![forbid(unsafe_code)]

use alembic_vmm::PtySanitizer;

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

fn sanitize_whole(input: &[u8]) -> Vec<u8> {
    let mut s = PtySanitizer::new();
    s.push(input)
}

fn sanitize_byte_by_byte(input: &[u8]) -> Vec<u8> {
    let mut s = PtySanitizer::new();
    let mut out = Vec::new();
    for b in input {
        out.extend_from_slice(&s.push(&[*b]));
    }
    out
}

fn sanitize_random_splits(input: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut s = PtySanitizer::new();
    let mut out = Vec::new();
    let mut off = 0;
    while off < input.len() {
        let step = 1 + rng.pick(17);
        let end = (off + step).min(input.len());
        out.extend_from_slice(&s.push(&input[off..end]));
        off = end;
    }
    out
}

fn assert_output_safe(out: &[u8]) {
    let mut i = 0;
    while i < out.len() {
        let b = out[i];
        assert!(
            b == 0x1B || matches!(b, b'\r' | b'\n' | b'\t' | 0x08 | 0x20..=0x7E) || b >= 0x80,
            "disallowed control byte 0x{b:02x} at offset {i}"
        );
        if b == 0x1B {
            let next = *out.get(i + 1).expect("dangling ESC in sanitized output");
            assert!(
                !matches!(next, b']' | b'P' | b'_' | b'^' | b'X'),
                "forbidden string escape ESC {} survived at offset {i}",
                next as char
            );
            if next == b'[' {
                let mut j = i + 2;
                let mut param_len = 0;
                while j < out.len() && (0x20..=0x3F).contains(&out[j]) {
                    param_len += 1;
                    j += 1;
                }
                assert!(param_len <= 64, "oversized CSI param survived");
                let fin = *out.get(j).expect("unterminated CSI in sanitized output");
                assert!(
                    (0x40..=0x7E).contains(&fin),
                    "invalid CSI final byte 0x{fin:02x}"
                );
                let params = &out[i + 2..j];
                assert!(
                    !(fin == b'J' && params == b"3"),
                    "CSI 3J scrollback clear survived"
                );
                i = j + 1;
                continue;
            }
            assert!(
                matches!(next, b'7' | b'8' | b'M'),
                "unexpected ESC sequence ESC 0x{next:02x}"
            );
            i += 2;
            continue;
        }
        i += 1;
    }

    let text = String::from_utf8(out.to_vec()).expect("sanitized output must remain valid UTF-8");
    for ch in text.chars() {
        let cp = ch as u32;
        assert!(
            !(0x80..=0x9F).contains(&cp),
            "decoded C1 control U+{cp:04X} survived"
        );
        assert!(
            !matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069),
            "Unicode Bidi override/isolate U+{cp:04X} survived"
        );
    }
}

fn build_adversarial_stream(rng: &mut Rng, segments: usize) -> Vec<u8> {
    const TOKENS: &[&[u8]] = &[
        b"hello",
        b" \r\n\t\x08",
        b"\x1b[32m",
        b"\x1b[0m",
        b"\x1b[?1049h",
        b"\x1b[?1049l",
        b"\x1b[2J",
        b"\x1b[3J",
        b"\x1b[8;50;100t",
        b"\x1b[6n",
        b"\x1b[>0q",
        b"\x1b[?9999h",
        b"\x1b]52;c;ZXZpbA==\x07",
        b"\x1b]52;c;ZXZpbA==\x1b\\",
        b"\x1b]8;;https://evil.test\x07",
        b"\xc2\x9d52;c;Y2xpcA==\xc2\x9c",
        b"\xc2\x9b8;50;100t",
        b"\x1bP1$r\x1b\\",
        b"\x1b_Gpayload\x1b\\",
        b"\x1b^secret\x1b\\",
        b"\x1bXignored\x1b\\",
        b"\x1b(B",
        b"\x1b7\x1b8\x1bM",
        b"\x00\x07\x0b\x0c\x7f\x80\x9d\x9b",
        b"\x1b",
        b"\xc2",
        b"\xe2\x80",
        b"\xf0\x9f\x9a",
        b"\xff\xfe",
        "\u{202E}".as_bytes(),
        "\u{202C}".as_bytes(),
        "\u{2066}".as_bytes(),
        "\u{2069}".as_bytes(),
        "✓─€λ£".as_bytes(),
    ];
    let mut out = Vec::new();
    for _ in 0..segments {
        if rng.pick(10) == 0 {
            // Mix arbitrary raw bytes (including malformed UTF-8 and nested ESC/C2).
            let len = 1 + rng.pick(12);
            for _ in 0..len {
                out.push((rng.next_u64() & 0xFF) as u8);
            }
        } else if rng.pick(20) == 0 {
            // Oversized CSI parameter bomb.
            out.extend_from_slice(b"\x1b[");
            let n = 60 + rng.pick(80);
            out.extend(std::iter::repeat_n(b'1', n));
            out.push(b'm');
        } else {
            out.extend_from_slice(TOKENS[rng.pick(TOKENS.len())]);
        }
    }
    out
}

#[test]
fn pty_sanitizer_fuzz_chunk_invariance_and_safety() {
    let mut rng = Rng(0x5054_595F_4655_5A5A);
    for _ in 0..500 {
        let segs = 1 + rng.pick(40);
        let input = build_adversarial_stream(&mut rng, segs);
        let whole = sanitize_whole(&input);
        let byte_by_byte = sanitize_byte_by_byte(&input);
        let random_split = sanitize_random_splits(&input, &mut rng);

        assert_eq!(whole, byte_by_byte, "byte-by-byte split diverged");
        assert_eq!(whole, random_split, "random chunk split diverged");
        assert!(whole.len() <= input.len(), "output expanded past input");
        assert_output_safe(&whole);
    }
}

#[test]
fn pty_sanitizer_handles_large_adversarial_stream() {
    let mut rng = Rng(0xB16B_00B5_2026_0001);
    let mut input = Vec::with_capacity(1024 * 1024 + 4096);
    while input.len() < 1024 * 1024 {
        input.extend_from_slice(&build_adversarial_stream(&mut rng, 64));
    }
    let out = sanitize_whole(&input);
    assert!(out.len() <= input.len());
    assert_output_safe(&out);
}
