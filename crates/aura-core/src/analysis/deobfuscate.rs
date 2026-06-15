//! De-obfuscation of shell code.
//!
//! Malicious PKGBUILDs/`.install` hooks routinely hide their payload from naive
//! string matching with two cheap shell tricks:
//!
//! * **ANSI-C quoting** — `$'\x63'` is the character `c`, `$'\141'` is `a`. Bash
//!   decodes the escape at parse time, so the literal command name never appears
//!   in the source.
//! * **Quote-splitting** — a single word is assembled from many adjacent quoted
//!   fragments (`"b"'u''n'` becomes `bun`). Again, the contiguous word is never
//!   written out.
//!
//! Neither is used in legitimate packaging, so the *presence* of these patterns
//! is itself a strong red flag (reported by `evasion/obfuscated-shell`). On top
//! of that, [`deobfuscated_scripts`] reconstructs the plain text so the existing
//! rules (pipe-to-shell, `supplychain/runtime-package-install`, …) can see
//! through the disguise.

use std::sync::LazyLock;

use regex::Regex;

use super::ScanContext;

/// ANSI-C quoting (`$'…'`) that contains a hex (`\xNN`) or octal (`\NNN`)
/// escape. Named escapes like `$'\n'`/`$'\t'` are deliberately excluded — those
/// have legitimate uses (newline/tab literals), whereas hex/octal escapes of
/// otherwise-printable characters are an obfuscation hallmark.
static ANSI_C_ESCAPE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$'[^']*\\(?:x[0-9A-Fa-f]|[0-7])").expect("valid regex"));

/// A run of at least three adjacent short quoted fragments with no whitespace
/// between them — e.g. `"b"'u''n'`. Each fragment holds at most two literal
/// characters and no `$`, which distinguishes character-splitting from
/// legitimate space-separated quoted arguments (`cmd 'a' 'b' 'c'`) and from
/// variable concatenation (`"$a""$b"`).
static QUOTE_SPLIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?:'[^'$]{0,2}'|"[^"$]{0,2}"){3,}"#).expect("valid regex"));

/// Returns `true` if the line shows signs of shell obfuscation.
pub(crate) fn looks_obfuscated(line: &str) -> bool {
    ANSI_C_ESCAPE.is_match(line) || QUOTE_SPLIT.is_match(line)
}

/// Decodes a single ANSI-C `$'…'` body (the text between the quotes) into its
/// literal characters.
fn decode_ansi_c_body(body: &str) -> String {
    let mut out = String::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' || i + 1 >= bytes.len() {
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        // We are at a backslash with at least one following byte.
        match bytes[i + 1] {
            b'x' => {
                // \xHH — one or two hex digits.
                let start = i + 2;
                let mut end = start;
                while end < bytes.len() && end < start + 2 && bytes[end].is_ascii_hexdigit() {
                    end += 1;
                }
                if end > start {
                    if let Ok(v) = u8::from_str_radix(&body[start..end], 16) {
                        out.push(v as char);
                    }
                    i = end;
                } else {
                    out.push('x');
                    i += 2;
                }
            }
            b'u' | b'U' => {
                // \uHHHH / \UHHHHHHHH — up to 4 / 8 hex digits.
                let max = if bytes[i + 1] == b'u' { 4 } else { 8 };
                let start = i + 2;
                let mut end = start;
                while end < bytes.len() && end < start + max && bytes[end].is_ascii_hexdigit() {
                    end += 1;
                }
                if end > start {
                    if let Some(c) = u32::from_str_radix(&body[start..end], 16)
                        .ok()
                        .and_then(char::from_u32)
                    {
                        out.push(c);
                    }
                    i = end;
                } else {
                    out.push(bytes[i + 1] as char);
                    i += 2;
                }
            }
            b'0'..=b'7' => {
                // \NNN — one to three octal digits.
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && end < start + 3 && (b'0'..=b'7').contains(&bytes[end]) {
                    end += 1;
                }
                if let Ok(v) = u8::from_str_radix(&body[start..end], 8) {
                    out.push(v as char);
                }
                i = end;
            }
            c => {
                // Named escapes and literal-escaped characters.
                let decoded = match c {
                    b'n' => '\n',
                    b't' => '\t',
                    b'r' => '\r',
                    b'a' => '\x07',
                    b'b' => '\x08',
                    b'e' | b'E' => '\x1b',
                    b'f' => '\x0c',
                    b'v' => '\x0b',
                    other => other as char, // \\ \' \" and anything else: take literally
                };
                out.push(decoded);
                i += 2;
            }
        }
    }
    out
}

/// Reconstructs the plain-text command from an obfuscated line: decodes every
/// ANSI-C `$'…'` segment and then removes the remaining quote characters so
/// adjacent fragments glue back into words.
pub(crate) fn deobfuscate_line(line: &str) -> String {
    let mut out = String::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // ANSI-C quoting: `$'…'`, honoring `\'` inside the body.
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            let body_start = i + 2;
            let mut j = body_start;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == b'\'' {
                    break;
                }
                j += 1;
            }
            if j <= bytes.len() {
                let body_end = j.min(bytes.len());
                out.push_str(&decode_ansi_c_body(&line[body_start..body_end]));
                i = body_end + 1; // skip past the closing quote (or end)
                continue;
            }
        }
        // Drop bare quote characters to splice adjacent fragments together.
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            i += 1;
            continue;
        }
        // Advance by a full UTF-8 char so we never split a multibyte sequence.
        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&line[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// For every script in `ctx`, returns a parallel copy in which obfuscated lines
/// are decoded and all other lines are blanked out. Blanking keeps line numbers
/// aligned with the original (so findings report the right line) and prevents
/// non-obfuscated lines from matching a second time. Scripts without any
/// obfuscated line are skipped entirely, so normal packages incur no extra work.
///
/// The original script name is preserved so downstream severity logic
/// (`script != "PKGBUILD"` → install hook) and labelling stay correct.
pub(crate) fn deobfuscated_scripts(ctx: &ScanContext) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, content) in ctx.all_scripts() {
        let mut any = false;
        let mut decoded = String::new();
        for line in content.lines() {
            if looks_obfuscated(line) {
                any = true;
                decoded.push_str(&deobfuscate_line(line));
            }
            decoded.push('\n');
        }
        if any {
            out.push((name.to_string(), decoded));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"$'\x63'"d" "/"'t'"m"'p' && "b"'u''n' 'a'"d"'d' $'\141\x6e''s'"i""-"$'\143''o''l''o''r'$'\x73' 'n'"e"'x'"t""f"'i''l''e''-''j''s'"#;

    #[test]
    fn decodes_full_sample_payload() {
        assert_eq!(
            deobfuscate_line(SAMPLE),
            "cd /tmp && bun add ansi-colors nextfile-js"
        );
    }

    #[test]
    fn decodes_hex_and_octal() {
        assert_eq!(deobfuscate_line(r"$'\x63'"), "c");
        assert_eq!(deobfuscate_line(r"$'\141'"), "a");
        assert_eq!(deobfuscate_line(r"$'\141\x6e'"), "an");
    }

    #[test]
    fn glues_split_fragments() {
        assert_eq!(deobfuscate_line(r#""b"'u''n'"#), "bun");
    }

    #[test]
    fn preserves_named_escapes() {
        assert_eq!(deobfuscate_line(r"$'\t'"), "\t");
        assert_eq!(deobfuscate_line(r"$'\n'"), "\n");
    }

    #[test]
    fn flags_obfuscated_lines() {
        assert!(looks_obfuscated(SAMPLE));
        assert!(looks_obfuscated(r"$'\x63'd"));
        assert!(looks_obfuscated(r#""b"'u''n'"#));
    }

    #[test]
    fn does_not_flag_plain_or_legit_lines() {
        assert!(!looks_obfuscated("cd /tmp && bun add foo"));
        assert!(!looks_obfuscated("install -Dm644 'a.txt' 'b.txt'"));
        assert!(!looks_obfuscated(r#"printf '%s\n' "$line""#));
        assert!(!looks_obfuscated(r#"msg="$a""$b""#));
    }
}
