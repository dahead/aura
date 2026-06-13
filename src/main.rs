//! aura — Sicherheitsscanner für Archlinux-AUR-PKGBUILDs.

mod analysis;
mod cli;
mod input;
mod parser;
mod report;

use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{bail, Result};
use clap::Parser;

use analysis::{ScanContext, Severity};
use cli::{Cli, FormatArg};
use input::LoadedPkgbuild;
use report::Format;

/// Exit-Code für operative Fehler (Laden/Parsen), abgegrenzt von den
/// schweregradbasierten Codes 0/1/2 des Berichts.
const EXIT_ERROR: u8 = 10;

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("Fehler: {e:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn run() -> Result<i32> {
    let cli = Cli::parse();

    if cli.list_rules {
        for rule in analysis::rules::all_rules() {
            println!("{:<32} {}", rule.id(), rule.description());
        }
        return Ok(0);
    }

    let min_severity: Severity = cli
        .min_severity
        .parse()
        .map_err(|e: String| anyhow::anyhow!(e))?;

    let loaded = load_input(&cli)?;

    let model = parser::parse(&loaded.content)?;
    let ctx = ScanContext {
        source_name: loaded.source_name,
        raw: &loaded.content,
        model,
        extra_scripts: loaded.extra_scripts,
    };

    let report = analysis::analyze(&ctx);

    let stdout_tty = std::io::stdout().is_terminal();
    let format = match cli.format {
        Some(FormatArg::Human) => Format::Human,
        Some(FormatArg::Json) => Format::Json,
        None if stdout_tty => Format::Human,
        None => Format::Json,
    };
    let use_color = !cli.no_color && stdout_tty && format == Format::Human;

    let rendered = report::render(&report, format, min_severity, use_color);
    println!("{rendered}");

    Ok(report.exit_code())
}

/// Wählt anhand der CLI-Argumente die Eingabequelle aus.
fn load_input(cli: &Cli) -> Result<LoadedPkgbuild> {
    if let Some(pkg) = &cli.pkg {
        return input::aur::load(pkg);
    }
    match cli.target.as_deref() {
        Some("-") => input::stdin::load(),
        Some(path) => input::local::load(Path::new(path)),
        None => {
            // Ohne Argument: stdin nutzen, sofern es kein Terminal ist.
            if std::io::stdin().is_terminal() {
                bail!(
                    "keine Eingabe angegeben. Nutze einen PFAD, --pkg <name> oder pipe ein PKGBUILD über stdin (`-`)."
                );
            }
            input::stdin::load()
        }
    }
}
