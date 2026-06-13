//! Schweregrade für Funde sowie deren Abbildung auf Exit-Codes.

use std::fmt;

use serde::Serialize;

/// Schweregrad eines Sicherheitsfundes.
///
/// Die Reihenfolge der Varianten ist aufsteigend nach Risiko, sodass `Ord`
/// direkt zum Vergleichen und Bestimmen des höchsten Schweregrads taugt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Reine Information, kein Risiko.
    Info,
    /// Geringfügig auffällig.
    Low,
    /// Sollte geprüft werden.
    Medium,
    /// Wahrscheinlich gefährlich.
    High,
    /// Mit hoher Wahrscheinlichkeit bösartig.
    Critical,
}

impl Severity {
    /// Kurzes Label für Reports.
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    /// Punktwert für die Aggregation eines Gesamt-Scores.
    pub fn score(self) -> u32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 5,
            Severity::High => 20,
            Severity::Critical => 50,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl std::str::FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            other => Err(format!("unbekannter Schweregrad: {other}")),
        }
    }
}

/// Exit-Code-Politik für Skript-/CI-Nutzung.
///
/// - `0` = sauber (keine Funde oberhalb von `Info`)
/// - `1` = Warnungen (höchstens `Medium`)
/// - `2` = kritisch (`High` oder `Critical`)
pub fn exit_code_for(highest: Option<Severity>) -> i32 {
    match highest {
        None | Some(Severity::Info) | Some(Severity::Low) => 0,
        Some(Severity::Medium) => 1,
        Some(Severity::High) | Some(Severity::Critical) => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering_is_ascending_by_risk() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Info < Severity::Low);
    }

    #[test]
    fn exit_codes_follow_policy() {
        assert_eq!(exit_code_for(None), 0);
        assert_eq!(exit_code_for(Some(Severity::Low)), 0);
        assert_eq!(exit_code_for(Some(Severity::Medium)), 1);
        assert_eq!(exit_code_for(Some(Severity::High)), 2);
        assert_eq!(exit_code_for(Some(Severity::Critical)), 2);
    }

    #[test]
    fn parses_case_insensitively() {
        assert_eq!("HIGH".parse::<Severity>().unwrap(), Severity::High);
        assert!("bogus".parse::<Severity>().is_err());
    }
}
