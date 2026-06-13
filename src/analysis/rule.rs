//! Der `Rule`-Trait und der `Finding`-Typ — das gemeinsame Vokabular aller
//! Regeln.

use serde::Serialize;

use super::ScanContext;
use super::severity::Severity;

/// Ein einzelner Sicherheitsfund.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Stabile Kennung der Regel, z.B. `rce/pipe-to-shell`.
    pub rule_id: &'static str,
    /// Schweregrad.
    pub severity: Severity,
    /// Menschlich lesbare Beschreibung des Problems.
    pub message: String,
    /// 1-basierte Zeilennummer im PKGBUILD, falls bekannt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Auslösender Codeausschnitt, falls vorhanden.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    /// Im Diff-Modus: ob dieser Fund auf einer gegenüber der Vorversion neu
    /// hinzugefügten Zeile bzw. Änderung beruht.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub new_line: bool,
}

impl Finding {
    /// Erzeugt einen Fund ohne Zeilen-/Snippet-Angabe.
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

    /// Markiert den Fund als gegenüber der Vorversion neu (Diff-Modus).
    pub fn mark_new(mut self) -> Self {
        self.new_line = true;
        self
    }

    /// Setzt die Zeilennummer (1-basiert).
    pub fn at_line(mut self, line: usize) -> Self {
        self.line = Some(line);
        self
    }

    /// Setzt den auslösenden Codeausschnitt (auf eine sinnvolle Länge gekürzt).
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

/// Eine Sicherheitsregel, die einen PKGBUILD-Kontext prüft.
pub trait Rule {
    /// Stabile Kennung (Namespace/Name), z.B. `rce/pipe-to-shell`.
    fn id(&self) -> &'static str;

    /// Kurze Beschreibung, wonach die Regel sucht.
    fn description(&self) -> &'static str;

    /// Prüft den Kontext und liefert gefundene Probleme.
    fn check(&self, ctx: &ScanContext) -> Vec<Finding>;
}
