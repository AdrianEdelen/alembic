//! Streaming ECMA-48 / ANSI / VT escape sanitizer for untrusted guest PTY output.
//!
//! Strips terminal-injection vectors (OSC 52 clipboard read/write, OSC 8 hyperlinks,
//! OSC 0/2 title spoofing, DCS/APC/PM/SOS string sequences, 8-bit C1 controls, and
//! query/resize CSI sequences such as XTWINOPS, DA, and DSR) while preserving printable
//! UTF-8, basic line controls, SGR styling, cursor movement, and safe DEC modes.

#![forbid(unsafe_code)]

const MAX_CSI_PARAM_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StringKind {
    /// OSC (`ESC ]` or `0xC2 0x9D`): terminates on `BEL`, `ST`, `CAN`, or `SUB`.
    Osc,
    /// DCS / APC / PM / SOS: terminates on `ST`, `CAN`, or `SUB`.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Ground,
    /// Saw UTF-8 lead byte `0xC2`, waiting to distinguish C1 (`0x80..=0x9F`) from Latin-1.
    Utf8C2,
    /// Passing through `remaining` expected UTF-8 continuation bytes (`0x80..=0xBF`).
    Utf8Cont {
        remaining: u8,
        pending: [u8; 4],
        len: u8,
    },
    Esc,
    /// Skipping one designation byte after `ESC (` or `ESC )`.
    EscDesignate,
    Csi {
        params: Vec<u8>,
    },
    CsiDiscard,
    StringConsume {
        kind: StringKind,
        saw_esc: bool,
        saw_c2: bool,
    },
}

/// Stateful byte-stream sanitizer filtering outbound guest PTY bytes before host display.
#[derive(Debug, Clone)]
pub struct PtySanitizer {
    state: State,
}

impl Default for PtySanitizer {
    fn default() -> Self {
        Self::new()
    }
}

impl PtySanitizer {
    pub fn new() -> Self {
        Self {
            state: State::Ground,
        }
    }

    /// Feed an arbitrary byte chunk and return sanitized host-safe output bytes.
    pub fn push(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            self.step(b, &mut out);
        }
        out
    }

    fn step(&mut self, b: u8, out: &mut Vec<u8>) {
        match &mut self.state {
            State::Ground => match b {
                0x1B => self.state = State::Esc,
                b'\r' | b'\n' | b'\t' | 0x08 | 0x20..=0x7E => out.push(b),
                // Possible 2-byte UTF-8 C1 control (`0xC2 0x80..=0x9F`).
                0xC2 => self.state = State::Utf8C2,
                // Other valid 2-byte UTF-8 lead bytes.
                0xC3..=0xDF => {
                    let mut pending = [0u8; 4];
                    pending[0] = b;
                    self.state = State::Utf8Cont {
                        remaining: 1,
                        pending,
                        len: 1,
                    };
                }
                // Valid 3-byte UTF-8 lead bytes.
                0xE0..=0xEF => {
                    let mut pending = [0u8; 4];
                    pending[0] = b;
                    self.state = State::Utf8Cont {
                        remaining: 2,
                        pending,
                        len: 1,
                    };
                }
                // Valid 4-byte UTF-8 lead bytes.
                0xF0..=0xF4 => {
                    let mut pending = [0u8; 4];
                    pending[0] = b;
                    self.state = State::Utf8Cont {
                        remaining: 3,
                        pending,
                        len: 1,
                    };
                }
                // Bare C0/DEL/8-bit C1 controls (`0x80..=0x9F`) and invalid lead bytes: drop.
                _ => {}
            },
            State::Utf8C2 => match b {
                0x9D => {
                    self.state = State::StringConsume {
                        kind: StringKind::Osc,
                        saw_esc: false,
                        saw_c2: false,
                    };
                }
                0x90 | 0x9F | 0x9E | 0x98 => {
                    self.state = State::StringConsume {
                        kind: StringKind::Other,
                        saw_esc: false,
                        saw_c2: false,
                    };
                }
                0x9B => {
                    self.state = State::CsiDiscard;
                }
                // Drop remaining decoded C1 controls (`U+0080..=U+009F`).
                0x80..=0x9F => {
                    self.state = State::Ground;
                }
                // Valid UTF-8 `U+00A0..=U+00BF` (e.g. NBSP, `£`, `§`).
                0xA0..=0xBF => {
                    out.push(0xC2);
                    out.push(b);
                    self.state = State::Ground;
                }
                // Malformed UTF-8: drop stray `0xC2` and re-process `b` from Ground.
                _ => {
                    self.state = State::Ground;
                    self.step(b, out);
                }
            },
            State::Utf8Cont {
                remaining,
                pending,
                len,
            } => {
                if (0x80..=0xBF).contains(&b) {
                    let idx = *len as usize;
                    pending[idx] = b;
                    *len += 1;
                    *remaining -= 1;
                    if *remaining == 0 {
                        let slice = &pending[..(*len as usize)];
                        if let Ok(s) = std::str::from_utf8(slice) {
                            let is_bidi = s.chars().any(|c| {
                                matches!(
                                    c,
                                    '\u{061C}'
                                        | '\u{200E}'
                                        | '\u{200F}'
                                        | '\u{202A}'..='\u{202E}'
                                        | '\u{2066}'..='\u{2069}'
                                )
                            });
                            if !is_bidi {
                                out.extend_from_slice(slice);
                            }
                        }
                        self.state = State::Ground;
                    }
                } else {
                    // Malformed UTF-8 sequence: drop incomplete bytes and re-process `b`.
                    self.state = State::Ground;
                    self.step(b, out);
                }
            }
            State::Esc => match b {
                b'[' => {
                    self.state = State::Csi {
                        params: Vec::with_capacity(16),
                    };
                }
                b']' => {
                    self.state = State::StringConsume {
                        kind: StringKind::Osc,
                        saw_esc: false,
                        saw_c2: false,
                    };
                }
                b'P' | b'_' | b'^' | b'X' => {
                    self.state = State::StringConsume {
                        kind: StringKind::Other,
                        saw_esc: false,
                        saw_c2: false,
                    };
                }
                b'7' | b'8' | b'M' => {
                    out.push(0x1B);
                    out.push(b);
                    self.state = State::Ground;
                }
                b'(' | b')' => {
                    self.state = State::EscDesignate;
                }
                _ => {
                    self.state = State::Ground;
                }
            },
            State::EscDesignate => {
                self.state = State::Ground;
            }
            State::Csi { params } => match b {
                0x18 | 0x1A => {
                    self.state = State::Ground;
                }
                0x1B => {
                    self.state = State::Esc;
                }
                0x20..=0x3F if params.len() < MAX_CSI_PARAM_BYTES => params.push(b),
                0x20..=0x3F => self.state = State::CsiDiscard,
                0x40..=0x7E => {
                    if is_allowed_csi(params, b) {
                        out.push(0x1B);
                        out.push(b'[');
                        out.extend_from_slice(params);
                        out.push(b);
                    }
                    self.state = State::Ground;
                }
                _ => {
                    self.state = State::CsiDiscard;
                }
            },
            State::CsiDiscard => match b {
                0x18 | 0x1A | 0x40..=0x7E => {
                    self.state = State::Ground;
                }
                0x1B => {
                    self.state = State::Esc;
                }
                _ => {}
            },
            State::StringConsume {
                kind,
                saw_esc,
                saw_c2,
            } => {
                let kind = *kind;
                if *saw_esc {
                    if b == b'\\' {
                        self.state = State::Ground;
                    } else {
                        *saw_esc = b == 0x1B;
                        *saw_c2 = b == 0xC2;
                    }
                    return;
                }
                if *saw_c2 {
                    if b == 0x9C {
                        self.state = State::Ground;
                    } else {
                        *saw_c2 = b == 0xC2;
                        *saw_esc = b == 0x1B;
                    }
                    return;
                }
                match b {
                    0x07 if kind == StringKind::Osc => self.state = State::Ground,
                    0x18 | 0x1A => self.state = State::Ground,
                    0x1B => *saw_esc = true,
                    0xC2 => *saw_c2 = true,
                    _ => {}
                }
            }
        }
    }
}

fn is_allowed_csi(params: &[u8], final_byte: u8) -> bool {
    if let Some(rest) = params.strip_prefix(b"?") {
        if !matches!(final_byte, b'h' | b'l') || rest.is_empty() {
            return false;
        }
        return rest.split(|&b| b == b';').all(|seg| {
            !seg.is_empty()
                && seg.iter().all(u8::is_ascii_digit)
                && matches!(
                    std::str::from_utf8(seg)
                        .ok()
                        .and_then(|s| s.parse::<u16>().ok()),
                    Some(1 | 7 | 12 | 25 | 47 | 1047 | 1048 | 1049 | 2004 | 2026)
                )
        });
    }

    // Standard CSI: digits and ';' only (reject private prefixes like `>`, `<`, `=`, `!`, and space intermediates).
    if !params.iter().all(|b| b.is_ascii_digit() || *b == b';') {
        return false;
    }

    // Block CSI 3 J (erase terminal scrollback buffer).
    if final_byte == b'J' && !matches!(params, b"" | b"0" | b"1" | b"2") {
        return false;
    }

    matches!(
        final_byte,
        b'm' // SGR
            | b'A' | b'B' | b'C' | b'D' | b'E' | b'F' | b'G' | b'H' | b'f' | b'd' // cursor
            | b'J' | b'K' | b'P' | b'X' | b'L' | b'M' | b'@' // erase/edit
            | b'S' | b'T' // scroll
            | b'r' // scroll region
            | b's' | b'u' // save/restore cursor
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn strips_osc_52_dcs_apc_pm_sos_and_8bit_c1() {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"before:");
        payload.extend_from_slice(b"\x1b]52;c;ZXZpbA==\x07"); // OSC 52 BEL
        payload.extend_from_slice(b"\x1b]52;c;cHduZWQ=\x1b\\"); // OSC 52 ST
        payload.extend_from_slice(b"\x1b]8;;https://evil.test\x07link\x1b]8;;\x07"); // OSC 8
        payload.extend_from_slice(b"\xc2\x9d52;c;Y2xpcA==\xc2\x9c"); // 8-bit OSC + ST
        payload.extend_from_slice(b"\x1bP1$r\x1b\\"); // DCS
        payload.extend_from_slice(b"\x1b_Gpayload\x1b\\"); // APC
        payload.extend_from_slice(b"\x1b^secret\x1b\\"); // PM
        payload.extend_from_slice(b"\x1bXignored\x1b\\"); // SOS
        payload.extend_from_slice(b"\xc2\x9b8;50;100t"); // 8-bit CSI XTWINOPS
        payload.extend_from_slice(b":after");

        let whole = sanitize_whole(&payload);
        let streamed = sanitize_byte_by_byte(&payload);
        assert_eq!(whole, b"before:link:after");
        assert_eq!(streamed, whole);
    }

    #[test]
    fn strips_dangerous_csi_and_oversized_params() {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"A\x1b[8;50;100tB\x1b[6nC\x1b[cD\x1b[>0qE");
        payload.extend_from_slice(b"\x1b[");
        payload.extend(std::iter::repeat_n(b'1', MAX_CSI_PARAM_BYTES + 16));
        payload.extend_from_slice(b"mF");
        payload.extend_from_slice(b"\x1b[?9999hG");

        let whole = sanitize_whole(&payload);
        let streamed = sanitize_byte_by_byte(&payload);
        assert_eq!(whole, b"ABCDEFG");
        assert_eq!(streamed, whole);
    }

    #[test]
    fn preserves_sgr_cursor_dec_modes_and_utf8() {
        let input = "\x1b[?1049h\x1b[2;5H\x1b[32mAGENT_OK ✓ ─ € λ £\x1b[0m\r\n\t\x08\x1b[?25l\x1b7\x1b8\x1b[?1049l".as_bytes();
        let whole = sanitize_whole(input);
        let streamed = sanitize_byte_by_byte(input);
        assert_eq!(whole, input);
        assert_eq!(streamed, input);
    }

    #[test]
    fn strips_bare_c0_and_invalid_c1_bytes() {
        let input = b"hi\x00\x07\x0b\x0c\x7f\x80\x9d\x9bthere\n";
        let whole = sanitize_whole(input);
        let streamed = sanitize_byte_by_byte(input);
        assert_eq!(whole, b"hithere\n");
        assert_eq!(streamed, whole);
    }

    #[test]
    fn strips_csi_3j_and_unicode_bidi_overrides() {
        let input =
            "ok\x1b[3J\x1b[2J\u{061C}\u{200E}\u{200F}\u{202E}evil\u{202C}\u{2066}iso\u{2069}!"
                .as_bytes();
        let whole = sanitize_whole(input);
        let streamed = sanitize_byte_by_byte(input);
        assert_eq!(whole, b"ok\x1b[2Jeviliso!");
        assert_eq!(streamed, whole);
    }
}
