//! Definition der Kommandozeilenschnittstelle.

use clap::{Parser, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FormatArg {
    /// Farbiger, lesbarer Terminal-Bericht.
    Human,
    /// Maschinenlesbares JSON.
    Json,
}

/// aura — prüft Archlinux-AUR-PKGBUILDs auf Sicherheitsprobleme.
#[derive(Debug, Parser)]
#[command(name = "aura", version, about, long_about = None)]
pub struct Cli {
    /// Pfad zu einem PKGBUILD oder Paketverzeichnis. `-` liest von stdin.
    #[arg(value_name = "PFAD")]
    pub target: Option<String>,

    /// Paketname: das PKGBUILD wird aus dem AUR geladen.
    #[arg(long, value_name = "NAME", conflicts_with = "target")]
    pub pkg: Option<String>,

    /// Ausgabeformat (Standard: human am Terminal, sonst json).
    #[arg(long, value_enum)]
    pub format: Option<FormatArg>,

    /// Nur Funde ab diesem Schweregrad anzeigen
    /// (info, low, medium, high, critical).
    #[arg(long, value_name = "STUFE", default_value = "info")]
    pub min_severity: String,

    /// Farbausgabe deaktivieren.
    #[arg(long)]
    pub no_color: bool,

    /// Alle aktiven Regeln (ID + Beschreibung) auflisten und beenden.
    #[arg(long)]
    pub list_rules: bool,
}
