//! Supply-chain rules: pulling in packages at build/install time.

use std::sync::LazyLock;

use regex::Regex;

use super::super::rule::Finding;
use super::super::severity::Severity;
use super::super::ScanContext;

/// Package managers that fetch packages from the network at run time and thus
/// load/execute unverified third-party code.
///
/// This is the core of the 2025 AUR malware incident: an `.install` hook that
/// runs `bun add …` as root.
static RUNTIME_INSTALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:npm|pnpm|yarn)\s+(?:install|add|i|exec)\b|\bbun\s+(?:add|install|x)\b|\b(?:npx|bunx)\b|\b(?:pip|pip3)\s+install\b|\bpython[0-9.]*\s+-m\s+pip\s+install\b|\bgem\s+install\b|\bcargo\s+install\b|\bgo\s+(?:install|get)\b|\bcomposer\s+(?:require|install|global)\b|\bdeno\s+(?:install|cache)\b",
    )
    .expect("valid regex")
});

pub fn runtime_package_install(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = Vec::new();
    // Scan the originals plus a de-obfuscated pass, so a `bun add` hidden behind
    // ANSI-C escapes / quote-splitting is still caught (the core obfuscation case).
    let deobfuscated = super::super::deobfuscate::deobfuscated_scripts(ctx);
    let scripts = ctx
        .all_scripts()
        .chain(deobfuscated.iter().map(|(n, c)| (n.as_str(), c.as_str())));
    for (script, content) in scripts {
        // A match in the PKGBUILD runs at build time (High); a match in an extra
        // script (`.install` hook) runs as root on (un)installation (Critical).
        let in_install_hook = script != "PKGBUILD";
        for (idx, line) in content.lines().enumerate() {
            if !RUNTIME_INSTALL.is_match(super::strip_comment(line)) {
                continue;
            }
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
                    "supplychain/runtime-package-install",
                    severity,
                    format!(
                        "Package manager pulls packages from the network at build/install time{context} — loads and executes unverified third-party code"
                    ),
                )
                .at_line(idx + 1)
                .with_snippet(line),
            );
        }
    }
    out
}
