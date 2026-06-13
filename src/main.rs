//! aura — Sicherheitsscanner für Archlinux-AUR-PKGBUILDs.

mod analysis;
mod cli;
mod diff;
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

    let mut report = if cli.diff {
        run_diff(&cli)?
    } else {
        let loaded = load_input(&cli)?;
        let model = parser::parse(&loaded.content)?;
        let ctx = ScanContext {
            source_name: loaded.source_name,
            raw: &loaded.content,
            model,
            extra_scripts: loaded.extra_scripts,
        };
        analysis::analyze(&ctx)
    };

    if cli.only_new {
        // Im Diff-Modus nur die neu eingeführten Funde betrachten — Score und
        // Exit-Code spiegeln dann ausschließlich das wider, was sich änderte.
        report.findings.retain(|f| f.new_line);
        report.recompute();
    }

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

/// Diff-Modus: vergleicht das AUR-Paket mit seiner Vorversion.
fn run_diff(cli: &Cli) -> Result<analysis::Report> {
    let Some(pkg) = &cli.pkg else {
        bail!("--diff benötigt --pkg <name> (Vergleich gegen die AUR-Git-Historie)");
    };

    let checkout = diff::aur_checkout(pkg)?;
    // Neue Version aus dem ausgecheckten Arbeitsbaum laden (inkl. .install-Hooks).
    let loaded = input::local::load(checkout.path())?;
    let model = parser::parse(&loaded.content)?;
    let ctx = ScanContext {
        source_name: format!("aur:{pkg} (diff)"),
        raw: &loaded.content,
        model,
        extra_scripts: loaded.extra_scripts,
    };
    let mut report = analysis::analyze(&ctx);

    match &checkout.previous_pkgbuild {
        Some(prev) => {
            // Funde auf neu hinzugefügten Zeilen markieren.
            let added = diff::added_lines(prev, &loaded.content);
            for f in &mut report.findings {
                if let Some(line) = f.line
                    && added.contains(&line)
                {
                    f.new_line = true;
                }
            }
            // Strukturelle Änderungen ergänzen.
            let old_model = parser::parse(prev)?;
            let mut changes = diff::analyze_changes(&old_model, &ctx.model);
            report.findings.append(&mut changes);
            report.recompute();
        }
        None => {
            eprintln!(
                "Hinweis: keine Vorversion im AUR-Git gefunden (nur ein Commit) — zeige normale Analyse."
            );
        }
    }

    Ok(report)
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
