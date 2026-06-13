//! Command-line interface definition.

use clap::{Parser, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FormatArg {
    /// Colored, human-readable terminal report.
    Human,
    /// Machine-readable JSON.
    Json,
}

/// aura — scans Arch Linux AUR PKGBUILDs for security issues.
#[derive(Debug, Parser)]
#[command(name = "aura", version, about, long_about = None)]
pub struct Cli {
    /// Path to a PKGBUILD or package directory. `-` reads from stdin.
    #[arg(value_name = "PATH")]
    pub target: Option<String>,

    /// Package name: load the PKGBUILD from the AUR.
    #[arg(long, value_name = "NAME", conflicts_with = "target")]
    pub pkg: Option<String>,

    /// Output format (default: human on a terminal, otherwise json).
    #[arg(long, value_enum)]
    pub format: Option<FormatArg>,

    /// Only show findings at or above this severity
    /// (info, low, medium, high, critical).
    #[arg(long, value_name = "LEVEL", default_value = "info")]
    pub min_severity: String,

    /// Override the exit-code policy: exit 2 if any finding reaches this
    /// severity, otherwise 0 (info, low, medium, high, critical).
    #[arg(long, value_name = "LEVEL")]
    pub fail_on: Option<String>,

    /// Disable colored output.
    #[arg(long)]
    pub no_color: bool,

    /// Load extra rules from a TOML file or directory (repeatable). Also reads
    /// `$AURA_RULES` (path-separated) and `~/.config/aura/rules.d/*.toml`.
    #[arg(long, value_name = "PATH")]
    pub rules: Vec<String>,

    /// List all active rules (ID + description) and exit.
    #[arg(long)]
    pub list_rules: bool,

    /// Compare against the previous version (AUR git history). Requires --pkg.
    /// Marks findings on newly added lines and reports structural changes
    /// (new install=, new depends, changed sources).
    #[arg(long)]
    pub diff: bool,

    /// Only show findings introduced by the diff (implies the diff view).
    #[arg(long, requires = "diff")]
    pub only_new: bool,
}
