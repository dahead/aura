//! Analysis engine: runs all rules over a PKGBUILD context and aggregates the
//! findings.

pub mod rule;
pub mod rules;
pub mod severity;

pub use rule::{Finding, Rule};
pub use severity::Severity;

use serde::Serialize;

use crate::parser::PkgModel;

/// Input context for the rules: everything a rule needs to make a judgement.
pub struct ScanContext<'a> {
    /// Source label (file path, package name, `<stdin>`).
    pub source_name: String,
    /// Raw PKGBUILD source text.
    pub raw: &'a str,
    /// Model extracted from the AST.
    pub model: PkgModel,
    /// Extra scripts shipped with the package that may run as root (typically
    /// the `.install` file): (name, content).
    pub extra_scripts: Vec<(String, String)>,
}

impl<'a> ScanContext<'a> {
    /// Iterates over `(name, content)` of all relevant scripts, including the
    /// PKGBUILD itself.
    pub fn all_scripts(&self) -> impl Iterator<Item = (&str, &str)> {
        std::iter::once(("PKGBUILD", self.raw)).chain(
            self.extra_scripts
                .iter()
                .map(|(n, c)| (n.as_str(), c.as_str())),
        )
    }
}

/// The overall result of an analysis.
#[derive(Debug, Serialize)]
pub struct Report {
    /// Label of the inspected source.
    pub source: String,
    /// All findings, sorted by severity (descending), then line.
    pub findings: Vec<Finding>,
    /// Aggregated risk score.
    pub score: u32,
    /// Highest severity encountered (if any).
    pub highest_severity: Option<Severity>,
}

impl Report {
    /// Exit code according to the severity policy.
    pub fn exit_code(&self) -> i32 {
        severity::exit_code_for(self.highest_severity)
    }

    /// Sorts the findings (highest severity first, then line) and recomputes the
    /// score and highest severity. Call after appending or filtering findings.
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

/// Runs all registered rules over the context.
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
