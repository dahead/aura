//! Human-readable, optionally colored terminal report.

use std::fmt::Write;

use owo_colors::{OwoColorize, Style};

use crate::analysis::{Report, Severity};

fn style_for(sev: Severity) -> Style {
    match sev {
        Severity::Critical => Style::new().bright_red().bold(),
        Severity::High => Style::new().red().bold(),
        Severity::Medium => Style::new().yellow(),
        Severity::Low => Style::new().cyan(),
        Severity::Info => Style::new().dimmed(),
    }
}

fn paint(text: &str, style: Style, use_color: bool) -> String {
    if use_color {
        text.style(style).to_string()
    } else {
        text.to_string()
    }
}

pub fn render(report: &Report, min_severity: Severity, use_color: bool) -> String {
    let mut out = String::new();

    let _ = writeln!(out, "PKGBUILD security report: {}", report.source);

    let shown: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity >= min_severity)
        .collect();

    if report.findings.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            paint("✓ No issues found.", Style::new().green().bold(), use_color)
        );
        return out;
    }

    for f in &shown {
        let badge = format!("[{}]", f.severity.label());
        let loc = match f.line {
            Some(l) => format!("line {l}"),
            None => "—".to_string(),
        };
        let new_marker = if f.new_line {
            paint("[NEW] ", Style::new().green().bold(), use_color)
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "{}{} {}  ({}, {})",
            new_marker,
            paint(&badge, style_for(f.severity), use_color),
            f.message,
            paint(f.rule_id, Style::new().dimmed(), use_color),
            loc,
        );
        if let Some(snippet) = &f.snippet {
            let _ = writeln!(out, "      {}", paint(snippet, Style::new().dimmed(), use_color));
        }
    }

    // Summary
    let hidden = report.findings.len() - shown.len();
    let _ = writeln!(out);
    let _ = write!(out, "Summary: {} finding(s)", report.findings.len());
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let n = report.findings.iter().filter(|f| f.severity == sev).count();
        if n > 0 {
            let _ = write!(out, ", {}", paint(&format!("{n}× {}", sev.label()), style_for(sev), use_color));
        }
    }
    let _ = writeln!(out, " — score {}", report.score);
    if hidden > 0 {
        let _ = writeln!(out, "({hidden} below {} hidden)", min_severity.label());
    }

    let verdict = match report.highest_severity {
        Some(Severity::Critical) | Some(Severity::High) => paint(
            "VERDICT: dangerous — do not install without careful review",
            Style::new().bright_red().bold(),
            use_color,
        ),
        Some(Severity::Medium) => paint(
            "VERDICT: suspicious — review before installing",
            Style::new().yellow().bold(),
            use_color,
        ),
        _ => paint("VERDICT: unremarkable", Style::new().green(), use_color),
    };
    let _ = writeln!(out, "{verdict}");

    out
}
