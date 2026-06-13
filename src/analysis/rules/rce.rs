//! Regeln zur Remote-Code-Ausführung.

use std::sync::LazyLock;

use regex::Regex;

use super::super::rule::Finding;
use super::super::severity::Severity;
use super::super::ScanContext;
use super::scan_regex;

/// Download eines Skripts, das direkt an eine Shell gepiped wird.
static PIPE_TO_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:curl|wget|fetch)\b[^|]*\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k|fi)?sh|python[0-9.]*|node|ruby|perl|php)\b",
    )
    .expect("gültige Regex")
});

/// Dekodieren (base64/xxd/openssl) und direktes Ausführen.
static DECODE_TO_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:base64\s+(?:-d|--decode)|xxd\s+-r|openssl\s+enc[^|]*-d)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|fi)?sh\b")
        .expect("gültige Regex")
});

/// Reverse-Shell-/Backdoor-Muster.
static REVERSE_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:/dev/(?:tcp|udp)/|\bbash\s+-i\b|\bnc\b[^|\n]*\s-e\b|\bncat\b[^|\n]*\s-e\b|\bmkfifo\b[^|\n]*\|\s*(?:nc|ncat)\b|\bsocat\b[^|\n]*exec)",
    )
    .expect("gültige Regex")
});

pub fn pipe_to_shell(ctx: &ScanContext) -> Vec<Finding> {
    scan_regex(
        ctx,
        &PIPE_TO_SHELL,
        "rce/pipe-to-shell",
        Severity::Critical,
        "Heruntergeladener Inhalt wird direkt an eine Shell gepiped — führt ungeprüften Remote-Code aus",
    )
}

pub fn decode_to_shell(ctx: &ScanContext) -> Vec<Finding> {
    scan_regex(
        ctx,
        &DECODE_TO_SHELL,
        "rce/decode-to-shell",
        Severity::Critical,
        "Dekodierte/obfuskierte Daten werden direkt an eine Shell gepiped",
    )
}

pub fn reverse_shell(ctx: &ScanContext) -> Vec<Finding> {
    scan_regex(
        ctx,
        &REVERSE_SHELL,
        "rce/reverse-shell",
        Severity::Critical,
        "Reverse-Shell- oder Backdoor-Muster erkannt",
    )
}

/// `eval` ist in einem PKGBUILD praktisch nie nötig und ein klassisches Mittel
/// zur Verschleierung. Wir melden jede Verwendung über das AST-Modell.
pub fn eval_usage(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = Vec::new();
    for (func, cmd) in ctx.model.all_commands() {
        if cmd.name == "eval" {
            let where_ = func.unwrap_or("(top-level)");
            out.push(
                Finding::new(
                    "rce/eval",
                    Severity::High,
                    format!("Verwendung von `eval` in {where_} — häufig zur Verschleierung genutzt"),
                )
                .at_line(cmd.line)
                .with_snippet(&cmd.text),
            );
        }
    }
    out
}
