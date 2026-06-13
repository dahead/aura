//! aura-core — the security analysis engine for Arch Linux AUR PKGBUILDs.
//!
//! This library holds everything that is independent of a particular front-end:
//! the Bash parser, the rule engine, the diff analysis, and the input loaders.
//! It is consumed by both the CLI (`aura`) and the web server (`aura-web`).
//!
//! Note: aura never executes a PKGBUILD — it only parses (tree-sitter) and runs
//! regex/heuristics — so analyzing untrusted input is safe.

pub mod analysis;
pub mod archive;
pub mod diff;
pub mod input;
pub mod parser;

pub use analysis::{analyze, Finding, Report, Rule, ScanContext, Severity};

/// Parses `content` as a PKGBUILD and runs the full rule set over it.
///
/// `source_name` is a label for the report (file path, package name, …), and
/// `extra_scripts` carries any associated scripts that run as root (typically
/// the `.install` file): `(name, content)`.
pub fn scan(
    source_name: impl Into<String>,
    content: &str,
    extra_scripts: Vec<(String, String)>,
) -> anyhow::Result<Report> {
    scan_with(source_name, content, extra_scripts, &[])
}

/// Like [`scan`], but also runs `extra_rules` (e.g. user-defined external rules)
/// alongside the built-ins.
pub fn scan_with(
    source_name: impl Into<String>,
    content: &str,
    extra_scripts: Vec<(String, String)>,
    extra_rules: &[Box<dyn Rule>],
) -> anyhow::Result<Report> {
    let model = parser::parse(content)?;
    let ctx = ScanContext {
        source_name: source_name.into(),
        raw: content,
        model,
        extra_scripts,
    };
    Ok(analysis::analyze_with(&ctx, extra_rules))
}
