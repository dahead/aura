//! Ausgabe des Analyseergebnisses (lesbar oder als JSON).

mod human;
mod json;

use crate::analysis::{Report, Severity};

/// Ausgabeformat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Farbiger, menschlich lesbarer Terminal-Bericht.
    Human,
    /// Maschinenlesbares JSON.
    Json,
}

/// Rendert den Bericht im gewünschten Format.
///
/// `min_severity` blendet Funde unterhalb des Schwellwerts in der Ausgabe aus;
/// der aggregierte Score und der Exit-Code des Berichts bleiben unberührt.
pub fn render(report: &Report, format: Format, min_severity: Severity, use_color: bool) -> String {
    match format {
        Format::Human => human::render(report, min_severity, use_color),
        Format::Json => json::render(report, min_severity),
    }
}
