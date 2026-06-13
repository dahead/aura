//! Analyse-Engine: führt alle Regeln über einen PKGBUILD-Kontext aus und
//! aggregiert die Funde.

pub mod rule;
pub mod rules;
pub mod severity;

pub use rule::{Finding, Rule};
pub use severity::Severity;

use serde::Serialize;

use crate::parser::PkgModel;

/// Eingabekontext für die Regeln: alles, was eine Regel zur Beurteilung braucht.
pub struct ScanContext<'a> {
    /// Bezeichnung der Quelle (Dateipfad, Paketname, `<stdin>`).
    pub source_name: String,
    /// Roher PKGBUILD-Quelltext.
    pub raw: &'a str,
    /// Aus dem AST extrahiertes Modell.
    pub model: PkgModel,
    /// Zusätzliche Skripte, die mit dem Paket ausgeliefert werden und als root
    /// laufen können (typischerweise die `.install`-Datei): (Name, Inhalt).
    pub extra_scripts: Vec<(String, String)>,
}

impl<'a> ScanContext<'a> {
    /// Iteriert über `(Name, Inhalt)` aller relevanten Skripte inklusive des
    /// PKGBUILD selbst.
    pub fn all_scripts(&self) -> impl Iterator<Item = (&str, &str)> {
        std::iter::once(("PKGBUILD", self.raw)).chain(
            self.extra_scripts
                .iter()
                .map(|(n, c)| (n.as_str(), c.as_str())),
        )
    }
}

/// Das Gesamtergebnis einer Analyse.
#[derive(Debug, Serialize)]
pub struct Report {
    /// Bezeichnung der geprüften Quelle.
    pub source: String,
    /// Alle Funde, sortiert nach Schweregrad (absteigend), dann Zeile.
    pub findings: Vec<Finding>,
    /// Aufsummierter Risiko-Score.
    pub score: u32,
    /// Höchster aufgetretener Schweregrad (falls vorhanden).
    pub highest_severity: Option<Severity>,
}

impl Report {
    /// Exit-Code gemäß Schweregrad-Politik.
    pub fn exit_code(&self) -> i32 {
        severity::exit_code_for(self.highest_severity)
    }

    /// Sortiert die Funde (höchster Schweregrad zuerst, dann Zeile) und
    /// berechnet Score und höchsten Schweregrad neu. Nach dem Anhängen oder
    /// Filtern von Funden aufrufen.
    pub fn recompute(&mut self) {
        self.findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(a.line.cmp(&b.line))
                .then(a.rule_id.cmp(b.rule_id))
        });
        self.score = self.findings.iter().map(|f| f.severity.score()).sum();
        self.highest_severity = self.findings.iter().map(|f| f.severity).max();
    }
}

/// Führt alle registrierten Regeln über den Kontext aus.
pub fn analyze(ctx: &ScanContext) -> Report {
    let mut findings = Vec::new();
    for rule in rules::all_rules() {
        findings.extend(rule.check(ctx));
    }

    let mut report = Report {
        source: ctx.source_name.clone(),
        findings,
        score: 0,
        highest_severity: None,
    };
    report.recompute();
    report
}
