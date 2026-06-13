//! aura — security scanner for Arch Linux AUR PKGBUILDs.

mod cli;
mod report;

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Result};
use clap::Parser;

use aura_core::input::LoadedPkgbuild;
use aura_core::{analysis, diff, input, parser, Rule, ScanContext, Severity};
use cli::{Cli, FormatArg};
use report::Format;

/// Exit code for operational errors (loading/parsing), distinct from the
/// severity-based report codes 0/1/2.
const EXIT_ERROR: u8 = 10;

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn run() -> Result<i32> {
    let cli = Cli::parse();
    let extra_rules = load_rules(&cli)?;

    if cli.list_rules {
        for rule in analysis::rules::all_rules() {
            println!("{:<32} {}", rule.id(), rule.description());
        }
        for rule in &extra_rules {
            println!("{:<32} {}  [custom]", rule.id(), rule.description());
        }
        return Ok(0);
    }

    // Startup banner (stderr, so stdout stays clean for JSON/piping).
    eprintln!("aura - {}", env!("CARGO_PKG_VERSION"));

    let min_severity: Severity = cli
        .min_severity
        .parse()
        .map_err(|e: String| anyhow::anyhow!(e))?;

    let mut report = if cli.diff {
        run_diff(&cli, &extra_rules)?
    } else {
        let loaded = load_input(&cli)?;
        aura_core::scan_with(
            loaded.source_name,
            &loaded.content,
            loaded.extra_scripts,
            &extra_rules,
        )?
    };

    if cli.only_new {
        // In diff mode, keep only newly introduced findings — score and exit
        // code then reflect solely what changed against the previous version.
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

    let code = match &cli.fail_on {
        Some(level) => {
            let threshold: Severity = level.parse().map_err(|e: String| anyhow::anyhow!(e))?;
            if report.highest_severity.is_some_and(|h| h >= threshold) {
                2
            } else {
                0
            }
        }
        None => report.exit_code(),
    };
    Ok(code)
}

/// Collects external rules from `--rules`, `$AURA_RULES`, and the default dir.
fn load_rules(cli: &Cli) -> Result<Vec<Box<dyn Rule>>> {
    let mut paths: Vec<PathBuf> = cli.rules.iter().map(PathBuf::from).collect();
    if let Some(env) = std::env::var_os("AURA_RULES") {
        paths.extend(std::env::split_paths(&env).filter(|p| !p.as_os_str().is_empty()));
    }
    if let Some(dir) = analysis::rules::external::default_rule_dir() {
        paths.push(dir);
    }
    analysis::rules::external::load_from_paths(&paths)
}

/// Diff mode: compare the AUR package against its previous version.
fn run_diff(cli: &Cli, extra_rules: &[Box<dyn Rule>]) -> Result<analysis::Report> {
    let Some(pkg) = &cli.pkg else {
        bail!("--diff requires --pkg <name> (compare against the AUR git history)");
    };

    let checkout = diff::aur_checkout(pkg)?;
    // Load the new version from the checked-out work tree (including .install hooks).
    let loaded = input::local::load(checkout.path())?;
    let model = parser::parse(&loaded.content)?;
    let ctx = ScanContext {
        source_name: format!("aur:{pkg} (diff)"),
        raw: &loaded.content,
        model,
        extra_scripts: loaded.extra_scripts,
    };
    let mut report = analysis::analyze_with(&ctx, extra_rules);

    match &checkout.previous_pkgbuild {
        Some(prev) => {
            // Mark findings that sit on newly added lines.
            let added = diff::added_lines(prev, &loaded.content);
            for f in &mut report.findings {
                if let Some(line) = f.line
                    && added.contains(&line)
                {
                    f.new_line = true;
                }
            }
            // Append structural changes.
            let old_model = parser::parse(prev)?;
            let mut changes = diff::analyze_changes(&old_model, &ctx.model);
            report.findings.append(&mut changes);
            report.recompute();
        }
        None => {
            eprintln!(
                "note: no previous version found in the AUR git history (single commit) — showing the normal analysis."
            );
        }
    }

    Ok(report)
}

/// Selects the input source based on the CLI arguments.
fn load_input(cli: &Cli) -> Result<LoadedPkgbuild> {
    if let Some(pkg) = &cli.pkg {
        return input::aur::load(pkg);
    }
    match cli.target.as_deref() {
        Some("-") => input::stdin::load(),
        Some(path) => input::local::load(Path::new(path)),
        None => {
            // No argument: read stdin if it is not a terminal.
            if std::io::stdin().is_terminal() {
                bail!(
                    "no input given. Provide a PATH, --pkg <name>, or pipe a PKGBUILD via stdin (`-`)."
                );
            }
            input::stdin::load()
        }
    }
}
