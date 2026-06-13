//! Output of the analysis result (human-readable or JSON).

mod human;
mod json;

use crate::analysis::{Report, Severity};

/// Output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Colored, human-readable terminal report.
    Human,
    /// Machine-readable JSON.
    Json,
}

/// Renders the report in the requested format.
///
/// `min_severity` hides findings below the threshold in the output; the
/// aggregated score and the report's exit code are unaffected.
pub fn render(report: &Report, format: Format, min_severity: Severity, use_color: bool) -> String {
    match format {
        Format::Human => human::render(report, min_severity, use_color),
        Format::Json => json::render(report, min_severity),
    }
}
