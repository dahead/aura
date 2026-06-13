//! The `Rule` trait and the `Finding` type — the shared vocabulary of all
//! rules.

use serde::Serialize;

use super::ScanContext;
use super::severity::Severity;

/// A single security finding.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Stable rule identifier, e.g. `rce/pipe-to-shell`.
    pub rule_id: &'static str,
    /// Severity.
    pub severity: Severity,
    /// Human-readable description of the issue.
    pub message: String,
    /// 1-based line number in the PKGBUILD, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Triggering code snippet, if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    /// In diff mode: whether this finding sits on a line/change that was newly
    /// added relative to the previous version.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub new_line: bool,
}

impl Finding {
    /// Creates a finding without a line/snippet.
    pub fn new(rule_id: &'static str, severity: Severity, message: impl Into<String>) -> Self {
        Finding {
            rule_id,
            severity,
            message: message.into(),
            line: None,
            snippet: None,
            new_line: false,
        }
    }

    /// Marks the finding as new relative to the previous version (diff mode).
    pub fn mark_new(mut self) -> Self {
        self.new_line = true;
        self
    }

    /// Sets the line number (1-based).
    pub fn at_line(mut self, line: usize) -> Self {
        self.line = Some(line);
        self
    }

    /// Sets the triggering code snippet (truncated to a sensible length).
    pub fn with_snippet(mut self, snippet: impl Into<String>) -> Self {
        let s = snippet.into();
        let trimmed = s.trim();
        let shown = if trimmed.chars().count() > 200 {
            let cut: String = trimmed.chars().take(200).collect();
            format!("{cut}…")
        } else {
            trimmed.to_string()
        };
        self.snippet = Some(shown);
        self
    }
}

/// A security rule that inspects a PKGBUILD context.
pub trait Rule {
    /// Stable identifier (namespace/name), e.g. `rce/pipe-to-shell`.
    fn id(&self) -> &'static str;

    /// Short description of what the rule looks for.
    fn description(&self) -> &'static str;

    /// Inspects the context and returns any issues found.
    fn check(&self, ctx: &ScanContext) -> Vec<Finding>;
}
