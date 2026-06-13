//! JSON-Ausgabe des Berichts.

use serde::Serialize;

use crate::analysis::{Finding, Report, Severity};

#[derive(Serialize)]
struct JsonReport<'a> {
    source: &'a str,
    score: u32,
    highest_severity: Option<Severity>,
    exit_code: i32,
    findings: Vec<&'a Finding>,
}

pub fn render(report: &Report, min_severity: Severity) -> String {
    let findings: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.severity >= min_severity)
        .collect();

    let json = JsonReport {
        source: &report.source,
        score: report.score,
        highest_severity: report.highest_severity,
        exit_code: report.exit_code(),
        findings,
    };

    serde_json::to_string_pretty(&json).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
}
