//! Regeln zu Supply-Chain-Risiken: Nachinstallation von Paketen zur Bau-/
//! Installationszeit.

use std::sync::LazyLock;

use regex::Regex;

use super::super::rule::Finding;
use super::super::severity::Severity;
use super::super::ScanContext;

/// Paketmanager, die zur Laufzeit Pakete aus dem Netz nachziehen und damit
/// ungeprüften Fremdcode laden/ausführen.
///
/// Dies ist der Kern des AUR-Malware-Vorfalls von 2025: ein `.install`-Hook,
/// der als root `bun add …` ausführt.
static RUNTIME_INSTALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:npm|pnpm|yarn)\s+(?:install|add|i|exec)\b|\bbun\s+(?:add|install|x)\b|\b(?:npx|bunx)\b|\b(?:pip|pip3)\s+install\b|\bpython[0-9.]*\s+-m\s+pip\s+install\b|\bgem\s+install\b|\bcargo\s+install\b|\bgo\s+(?:install|get)\b|\bcomposer\s+(?:require|install|global)\b|\bdeno\s+(?:install|cache)\b",
    )
    .expect("gültige Regex")
});

pub fn runtime_package_install(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = Vec::new();
    for (script, content) in ctx.all_scripts() {
        // Ein Treffer im PKGBUILD läuft zur Bauzeit (High); ein Treffer in einem
        // Zusatzskript (`.install`-Hook) läuft als root bei (De-)Installation
        // (Critical).
        let in_install_hook = script != "PKGBUILD";
        for (idx, line) in content.lines().enumerate() {
            if !RUNTIME_INSTALL.is_match(line) {
                continue;
            }
            let (severity, context) = if in_install_hook {
                (
                    Severity::Critical,
                    format!(" im Install-Hook `{script}` (läuft als root bei Installation)"),
                )
            } else {
                (Severity::High, String::new())
            };
            out.push(
                Finding::new(
                    "supplychain/runtime-package-install",
                    severity,
                    format!(
                        "Paketmanager zieht zur Bau-/Installationszeit Pakete aus dem Netz nach{context} — lädt und führt ungeprüften Fremdcode aus"
                    ),
                )
                .at_line(idx + 1)
                .with_snippet(line),
            );
        }
    }
    out
}
