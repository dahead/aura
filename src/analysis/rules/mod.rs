//! Regelkatalog v1 und die Registrierung aller Regeln.

mod exfil;
mod integrity;
mod privilege;
mod rce;
mod supplychain;

use regex::Regex;

use super::rule::{Finding, Rule};
use super::severity::Severity;
use super::ScanContext;

/// Adapter, der eine freie Funktion als [`Rule`] nutzbar macht — hält den
/// Regelkatalog kompakt, ohne pro Regel ein eigenes Struct zu brauchen.
pub struct FnRule {
    id: &'static str,
    description: &'static str,
    func: fn(&ScanContext) -> Vec<Finding>,
}

impl Rule for FnRule {
    fn id(&self) -> &'static str {
        self.id
    }
    fn description(&self) -> &'static str {
        self.description
    }
    fn check(&self, ctx: &ScanContext) -> Vec<Finding> {
        (self.func)(ctx)
    }
}

const fn rule(
    id: &'static str,
    description: &'static str,
    func: fn(&ScanContext) -> Vec<Finding>,
) -> FnRule {
    FnRule {
        id,
        description,
        func,
    }
}

/// Alle aktiven Regeln.
pub fn all_rules() -> Vec<Box<dyn Rule>> {
    vec![
        // Remote-Code-Ausführung
        Box::new(rule(
            "rce/pipe-to-shell",
            "Download direkt in eine Shell gepiped (curl|sh)",
            rce::pipe_to_shell,
        )),
        Box::new(rule(
            "rce/decode-to-shell",
            "Dekodierte/obfuskierte Daten in eine Shell gepiped",
            rce::decode_to_shell,
        )),
        Box::new(rule("rce/eval", "Verwendung von eval", rce::eval_usage)),
        Box::new(rule(
            "rce/reverse-shell",
            "Reverse-Shell- oder Backdoor-Muster",
            rce::reverse_shell,
        )),
        // Quell-Integrität
        Box::new(rule(
            "integrity/insecure-source-url",
            "source[] nutzt unverschlüsseltes http://",
            integrity::insecure_source_url,
        )),
        Box::new(rule(
            "integrity/skip-checksum",
            "Prüfsumme auf SKIP für eine heruntergeladene Quelle",
            integrity::skip_checksum,
        )),
        Box::new(rule(
            "integrity/unpinned-vcs",
            "VCS-Quelle ohne fixierten Commit/Tag",
            integrity::unpinned_vcs,
        )),
        // Privilegien & Systemmanipulation
        Box::new(rule(
            "privilege/sudo-in-build",
            "sudo/su innerhalb einer Build-Funktion",
            privilege::sudo_in_build,
        )),
        Box::new(rule(
            "privilege/write-outside-destdir",
            "Schreibzugriff außerhalb von $pkgdir/$srcdir",
            privilege::write_outside_destdir,
        )),
        Box::new(rule(
            "privilege/sensitive-target",
            "Manipulation sicherheitskritischer Systemdateien",
            privilege::sensitive_target,
        )),
        Box::new(rule(
            "privilege/setuid",
            "Setzen des setuid/setgid-Bits",
            privilege::setuid,
        )),
        Box::new(rule(
            "privilege/install-hook",
            "Paket enthält einen Install-Hook (läuft als root)",
            privilege::install_hook,
        )),
        // Supply-Chain
        Box::new(rule(
            "supplychain/runtime-package-install",
            "Paketmanager (npm/bun/pip/…) installiert zur Bau-/Installationszeit Pakete aus dem Netz",
            supplychain::runtime_package_install,
        )),
        // Netzwerk & Exfiltration
        Box::new(rule(
            "net/network-in-package",
            "Netzwerkzugriff in der package()-Funktion",
            exfil::network_in_package,
        )),
        Box::new(rule(
            "exfil/env-to-remote",
            "Senden von Umgebung/Credentials an einen entfernten Host",
            exfil::env_to_remote,
        )),
    ]
}

// ---------------------------------------------------------------------------
// Gemeinsame Hilfsfunktionen für regex- und modellbasierte Regeln
// ---------------------------------------------------------------------------

/// Durchsucht jede Zeile aller Skripte (PKGBUILD + Zusatzskripte) mit `re` und
/// erzeugt pro Treffer einen Fund. Bei Zusatzskripten wird der Skriptname der
/// Meldung vorangestellt.
pub(crate) fn scan_regex(
    ctx: &ScanContext,
    re: &Regex,
    rule_id: &'static str,
    severity: Severity,
    message: &str,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for (script, content) in ctx.all_scripts() {
        for (idx, line) in content.lines().enumerate() {
            if re.is_match(line) {
                let msg = if script == "PKGBUILD" {
                    message.to_string()
                } else {
                    format!("{message} (in {script})")
                };
                out.push(
                    Finding::new(rule_id, severity, msg)
                        .at_line(idx + 1)
                        .with_snippet(line),
                );
            }
        }
    }
    out
}

/// Liefert alle Zuweisungen, deren Name mit `source` beginnt (inkl.
/// architekturspezifischer Varianten wie `source_x86_64`).
pub(crate) fn source_assignments<'a>(
    ctx: &'a ScanContext,
) -> impl Iterator<Item = &'a crate::parser::Assignment> {
    ctx.model
        .assignments
        .iter()
        .filter(|a| a.name == "source" || a.name.starts_with("source_"))
}
