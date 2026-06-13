//! Diff analysis: comparing a PKGBUILD with its previous version from the AUR
//! git history.
//!
//! The real AUR malware incident was spotted through the diff against the
//! previous version (newly added `install=`, new `depends`, new `.install`
//! file). This module fetches the previous version, determines newly added
//! lines, and reports security-relevant structural changes.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use similar::{ChangeTag, TextDiff};

use crate::analysis::{Finding, Severity};
use crate::parser::{Assignment, PkgModel};

/// Package-manager runtimes whose *new* appearance as a dependency is
/// suspicious (they enable pulling in third-party code).
const RUNTIME_DEPS: [&str; 9] = [
    "bun", "deno", "nodejs", "npm", "yarn", "pnpm", "python-pip", "python-pipx", "node",
];

/// A temp directory removed automatically on drop.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An AUR git checkout: the checked-out (new) PKGBUILD lives in the directory,
/// `previous_pkgbuild` is the content of the previous version (if any).
pub struct AurCheckout {
    dir: TempDir,
    pub previous_pkgbuild: Option<String>,
}

impl AurCheckout {
    /// Path to the checked-out work tree (contains PKGBUILD + any `.install`).
    pub fn path(&self) -> &Path {
        &self.dir.0
    }
}

/// Shallow-clones (depth 2) the AUR git repo of `pkg` and reads the previous
/// version of the PKGBUILD. Returns a checkout whose work tree is the new version.
pub fn aur_checkout(pkg: &str) -> Result<AurCheckout> {
    if pkg.is_empty() || pkg.contains('/') || pkg.contains("..") {
        bail!("invalid package name: {pkg:?}");
    }
    ensure_git_available()?;

    let dir = make_temp_dir(pkg)?;
    let url = format!("https://aur.archlinux.org/{pkg}.git");
    let status = Command::new("git")
        .args(["clone", "--depth", "2", "--quiet", &url])
        .arg(&dir.0)
        .status()
        .context("failed to start git clone")?;
    if !status.success() {
        bail!("failed to clone the AUR git repo for `{pkg}` (does the package exist?)");
    }

    // Previous version: PKGBUILD from the second-to-last commit. Fails when there
    // is only a single commit — then no previous version exists.
    let previous_pkgbuild = git_show(&dir.0, "HEAD~1:PKGBUILD").ok();

    Ok(AurCheckout {
        dir,
        previous_pkgbuild,
    })
}

fn ensure_git_available() -> Result<()> {
    let ok = Command::new("git")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        bail!("`git` was not found — the diff mode (--diff) requires git");
    }
    Ok(())
}

fn make_temp_dir(pkg: &str) -> Result<TempDir> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!("aura-diff-{pkg}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&path)
        .with_context(|| format!("failed to create temp directory {}", path.display()))?;
    Ok(TempDir(path))
}

fn git_show(dir: &Path, object: &str) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["show", object])
        .output()
        .context("git show failed")?;
    if !out.status.success() {
        bail!("git show {object} failed");
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Returns the 1-based line numbers that are newly added in `new` relative to
/// `old`.
pub fn added_lines(old: &str, new: &str) -> BTreeSet<usize> {
    let diff = TextDiff::from_lines(old, new);
    let mut added = BTreeSet::new();
    for change in diff.iter_all_changes() {
        if change.tag() == ChangeTag::Insert
            && let Some(idx) = change.new_index()
        {
            added.insert(idx + 1);
        }
    }
    added
}

/// Base name of a dependency without a version constraint (`python>=3` → `python`).
fn dep_base_name(value: &str) -> &str {
    let end = value
        .find(['>', '<', '=', ':'])
        .unwrap_or(value.len());
    value[..end].trim()
}

/// Reports security-relevant structural changes between two versions.
pub fn analyze_changes(old: &PkgModel, new: &PkgModel) -> Vec<Finding> {
    let mut out = Vec::new();

    // 1) Newly added install hook.
    if old.assignment("install").is_none()
        && let Some(install) = new.assignment("install")
    {
        out.push(
            Finding::new(
                "diff/new-install-hook",
                Severity::Medium,
                format!(
                    "Install hook `{}` newly added relative to the previous version (runs as root)",
                    install.values.first().map(String::as_str).unwrap_or("")
                ),
            )
            .at_line(install.line)
            .mark_new(),
        );
    }

    // 2) New dependencies.
    for dep_field in ["depends", "makedepends", "checkdepends", "optdepends"] {
        let old_vals = values_of(old, dep_field);
        if let Some(new_assign) = new.assignment(dep_field) {
            for value in &new_assign.values {
                if old_vals.iter().any(|o| o == value) {
                    continue;
                }
                let base = dep_base_name(value);
                let is_runtime = RUNTIME_DEPS.contains(&base);
                let severity = if is_runtime { Severity::Medium } else { Severity::Info };
                let note = if is_runtime {
                    " (package-manager runtime — enables pulling in third-party code)"
                } else {
                    ""
                };
                out.push(
                    Finding::new(
                        "diff/new-dependency",
                        severity,
                        format!("New dependency `{value}` in {dep_field}{note}"),
                    )
                    .at_line(new_assign.line)
                    .mark_new(),
                );
            }
        }
    }

    // 3) New/changed sources.
    for new_assign in new
        .assignments
        .iter()
        .filter(|a| a.name == "source" || a.name.starts_with("source_"))
    {
        let old_vals = values_of(old, &new_assign.name);
        for value in &new_assign.values {
            if old_vals.iter().any(|o| o == value) {
                continue;
            }
            let insecure = value.contains("http://") || value.contains("ftp://");
            let severity = if insecure { Severity::Medium } else { Severity::Low };
            out.push(
                Finding::new(
                    "diff/changed-source",
                    severity,
                    format!("New/changed source relative to the previous version: `{value}`"),
                )
                .at_line(new_assign.line)
                .mark_new(),
            );
        }
    }

    out
}

fn values_of(model: &PkgModel, name: &str) -> Vec<String> {
    model
        .assignment(name)
        .map(|a: &Assignment| a.values.clone())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser;

    #[test]
    fn added_lines_detects_insertions() {
        let old = "a\nb\nc\n";
        let new = "a\nNEW1\nb\nNEW2\nc\n";
        let added = added_lines(old, new);
        assert!(added.contains(&2)); // NEW1
        assert!(added.contains(&4)); // NEW2
        assert!(!added.contains(&1)); // a unchanged
    }

    #[test]
    fn analyze_changes_flags_new_install_hook_and_runtime_dep() {
        let old = parser::parse("pkgname=x\ndepends=(python)\nsource=()\n").unwrap();
        let new = parser::parse(
            "pkgname=x\ndepends=('bun' python)\ninstall=x.install\nsource=()\n",
        )
        .unwrap();

        let findings = analyze_changes(&old, &new);
        let ids: Vec<_> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"diff/new-install-hook"));
        assert!(ids.contains(&"diff/new-dependency"));

        // The new bun dependency must be Medium (runtime), and all diff findings
        // are marked as new.
        let bun = findings
            .iter()
            .find(|f| f.rule_id == "diff/new-dependency" && f.message.contains("bun"))
            .expect("bun finding");
        assert_eq!(bun.severity, Severity::Medium);
        assert!(findings.iter().all(|f| f.new_line));
    }

    #[test]
    fn analyze_changes_quiet_when_unchanged() {
        let src = "pkgname=x\ndepends=(python)\nsource=()\n";
        let model = parser::parse(src).unwrap();
        assert!(analyze_changes(&model, &model).is_empty());
    }
}
