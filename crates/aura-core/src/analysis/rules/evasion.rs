//! Evasion rules: code written to hide what it does from inspection.

use super::super::ScanContext;
use super::super::deobfuscate::{deobfuscate_line, looks_obfuscated};
use super::super::rule::Finding;
use super::super::severity::Severity;
use super::strip_comment;

/// Truncates the decoded reconstruction for display, mirroring the snippet cap.
fn shorten(s: &str) -> String {
    let s = s.trim();
    if s.chars().count() > 200 {
        let cut: String = s.chars().take(200).collect();
        format!("{cut}…")
    } else {
        s.to_string()
    }
}

/// Flags shell code obfuscated with ANSI-C escapes (`$'\x63'`) or quote-splitting
/// (`"b"'u''n'`). Legitimate packaging never does this, so the technique itself
/// is the signal; the decoded command is included so the reviewer sees what was
/// being hidden. The deobfuscated text is additionally re-scanned by the other
/// rules (see `deobfuscate::deobfuscated_scripts`).
pub fn obfuscated_shell(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = Vec::new();
    for (script, content) in ctx.all_scripts() {
        let in_install_hook = script != "PKGBUILD";
        for (idx, line) in content.lines().enumerate() {
            let code = strip_comment(line);
            if !looks_obfuscated(code) {
                continue;
            }
            let decoded = shorten(&deobfuscate_line(code));
            let (severity, context) = if in_install_hook {
                (
                    Severity::Critical,
                    format!(" in install hook `{script}` (runs as root on installation)"),
                )
            } else {
                (Severity::High, String::new())
            };
            out.push(
                Finding::new(
                    "evasion/obfuscated-shell",
                    severity,
                    format!(
                        "Obfuscated shell code (ANSI-C escapes / quote-splitting){context} — decodes to: {decoded}"
                    ),
                )
                .at_line(idx + 1)
                .with_snippet(line),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser;

    fn ctx_for<'a>(raw: &'a str, extra: Vec<(String, String)>) -> ScanContext<'a> {
        ScanContext {
            source_name: "t".into(),
            raw,
            model: parser::parse(raw).unwrap(),
            extra_scripts: extra,
        }
    }

    const OBF: &str = r#"$'\x63'"d" "/"'t'"m"'p' && "b"'u''n' 'a'"d"'d' $'\141\x6e''s'"i""-"$'\143''o''l''o''r'$'\x73' 'n'"e"'x'"t""f"'i''l''e''-''j''s'"#;

    #[test]
    fn fires_on_obfuscated_install_hook_as_critical() {
        let install = format!("post_install() {{\n  {OBF}\n}}\n");
        let ctx = ctx_for("pkgname=foo\n", vec![("foo.install".into(), install)]);
        let findings = obfuscated_shell(&ctx);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(findings[0].message.contains("bun add ansi-colors nextfile-js"));
    }

    #[test]
    fn fires_in_pkgbuild_as_high() {
        let src = format!("build() {{\n  {OBF}\n}}\n");
        let findings = obfuscated_shell(&ctx_for(&src, Vec::new()));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn clean_pkgbuild_does_not_fire() {
        let src = "pkgname=foo\nbuild() { make; }\npackage() { install -Dm755 foo \"$pkgdir/usr/bin/foo\"; }\n";
        assert!(obfuscated_shell(&ctx_for(src, Vec::new())).is_empty());
    }
}
