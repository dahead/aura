//! Remote-code-execution rules.

use std::sync::LazyLock;

use regex::Regex;

use super::super::rule::Finding;
use super::super::severity::Severity;
use super::super::ScanContext;
use super::scan_regex;

/// A downloaded script piped directly into a shell or interpreter.
static PIPE_TO_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:curl|wget|fetch)\b[^|]*\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k|fi)?sh|python[0-9.]*|node|ruby|perl|php)\b",
    )
    .expect("valid regex")
});

/// Decoding (base64/xxd/openssl) and executing directly.
static DECODE_TO_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:base64\s+(?:-d|--decode)|xxd\s+-r|openssl\s+enc[^|]*-d)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|fi)?sh\b")
        .expect("valid regex")
});

/// Reverse-shell / backdoor patterns.
static REVERSE_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:/dev/(?:tcp|udp)/|\bbash\s+-i\b|\bnc\b[^|\n]*\s-e\b|\bncat\b[^|\n]*\s-e\b|\bmkfifo\b[^|\n]*\|\s*(?:nc|ncat)\b|\bsocat\b[^|\n]*exec)",
    )
    .expect("valid regex")
});

pub fn pipe_to_shell(ctx: &ScanContext) -> Vec<Finding> {
    scan_regex(
        ctx,
        &PIPE_TO_SHELL,
        "rce/pipe-to-shell",
        Severity::Critical,
        "Downloaded content is piped directly into a shell — executes unverified remote code",
    )
}

pub fn decode_to_shell(ctx: &ScanContext) -> Vec<Finding> {
    scan_regex(
        ctx,
        &DECODE_TO_SHELL,
        "rce/decode-to-shell",
        Severity::Critical,
        "Decoded/obfuscated data is piped directly into a shell",
    )
}

pub fn reverse_shell(ctx: &ScanContext) -> Vec<Finding> {
    scan_regex(
        ctx,
        &REVERSE_SHELL,
        "rce/reverse-shell",
        Severity::Critical,
        "Reverse-shell or backdoor pattern detected",
    )
}

/// `eval` is essentially never needed in a PKGBUILD and is a classic
/// obfuscation tool. Every use is reported via the AST model.
pub fn eval_usage(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = Vec::new();
    for (func, cmd) in ctx.model.all_commands() {
        if cmd.name == "eval" {
            let where_ = func.unwrap_or("(top-level)");
            out.push(
                Finding::new(
                    "rce/eval",
                    Severity::High,
                    format!("Use of `eval` in {where_} — frequently used for obfuscation"),
                )
                .at_line(cmd.line)
                .with_snippet(&cmd.text),
            );
        }
    }
    out
}
