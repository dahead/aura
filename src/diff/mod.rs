//! Diff-Analyse: Vergleich eines PKGBUILD mit seiner Vorversion aus der
//! AUR-Git-Historie.
//!
//! Der reale AUR-Malware-Vorfall fiel durch den Diff zur Vorversion auf
//! (neu hinzugefügtes `install=`, neue `depends`, neue `.install`-Datei). Dieses
//! Modul beschafft die Vorversion, bestimmt neu hinzugefügte Zeilen und meldet
//! sicherheitsrelevante strukturelle Änderungen.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use similar::{ChangeTag, TextDiff};

use crate::analysis::{Finding, Severity};
use crate::parser::{Assignment, PkgModel};

/// Paketmanager-Runtimes, deren *neues* Auftauchen als Abhängigkeit verdächtig
/// ist (sie ermöglichen Nachinstallation von Fremdcode).
const RUNTIME_DEPS: [&str; 9] = [
    "bun", "deno", "nodejs", "npm", "yarn", "pnpm", "python-pip", "python-pipx", "node",
];

/// Ein bei Drop automatisch gelöschtes Temp-Verzeichnis.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Ein AUR-Git-Checkout: das ausgecheckte (neue) PKGBUILD liegt im Verzeichnis,
/// `previous_pkgbuild` ist der Inhalt der Vorversion (falls vorhanden).
pub struct AurCheckout {
    dir: TempDir,
    pub previous_pkgbuild: Option<String>,
}

impl AurCheckout {
    /// Pfad zum ausgecheckten Arbeitsbaum (enthält PKGBUILD + ggf. `.install`).
    pub fn path(&self) -> &Path {
        &self.dir.0
    }
}

/// Klont das AUR-Git-Repo von `pkg` flach (Tiefe 2) und liest die Vorversion des
/// PKGBUILD. Gibt einen Checkout zurück, dessen Arbeitsbaum die neue Version ist.
pub fn aur_checkout(pkg: &str) -> Result<AurCheckout> {
    if pkg.is_empty() || pkg.contains('/') || pkg.contains("..") {
        bail!("ungültiger Paketname: {pkg:?}");
    }
    ensure_git_available()?;

    let dir = make_temp_dir(pkg)?;
    let url = format!("https://aur.archlinux.org/{pkg}.git");
    let status = Command::new("git")
        .args(["clone", "--depth", "2", "--quiet", &url])
        .arg(&dir.0)
        .status()
        .context("git clone konnte nicht gestartet werden")?;
    if !status.success() {
        bail!("AUR-Git-Repo für `{pkg}` konnte nicht geklont werden (existiert das Paket?)");
    }

    // Vorversion: PKGBUILD aus dem vorletzten Commit. Schlägt fehl, wenn es nur
    // einen Commit gibt — dann existiert keine Vorversion.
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
        bail!("`git` wurde nicht gefunden — für den Diff-Modus (--diff) wird git benötigt");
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
        .with_context(|| format!("Temp-Verzeichnis {} konnte nicht angelegt werden", path.display()))?;
    Ok(TempDir(path))
}

fn git_show(dir: &Path, object: &str) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["show", object])
        .output()
        .context("git show fehlgeschlagen")?;
    if !out.status.success() {
        bail!("git show {object} fehlgeschlagen");
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Liefert die 1-basierten Zeilennummern, die in `new` gegenüber `old` neu
/// hinzugekommen sind.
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

/// Basisname einer Abhängigkeit ohne Versionsbedingung (`python>=3` → `python`).
fn dep_base_name(value: &str) -> &str {
    let end = value
        .find(['>', '<', '=', ':'])
        .unwrap_or(value.len());
    value[..end].trim()
}

/// Meldet sicherheitsrelevante strukturelle Änderungen zwischen zwei Versionen.
pub fn analyze_changes(old: &PkgModel, new: &PkgModel) -> Vec<Finding> {
    let mut out = Vec::new();

    // 1) Neu hinzugefügter Install-Hook.
    if old.assignment("install").is_none()
        && let Some(install) = new.assignment("install")
    {
        out.push(
            Finding::new(
                "diff/new-install-hook",
                Severity::Medium,
                format!(
                    "Gegenüber der Vorversion neu hinzugefügter Install-Hook `{}` (läuft als root)",
                    install.values.first().map(String::as_str).unwrap_or("")
                ),
            )
            .at_line(install.line)
            .mark_new(),
        );
    }

    // 2) Neue Abhängigkeiten.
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
                    " (Paketmanager-Runtime — ermöglicht Nachinstallation von Fremdcode)"
                } else {
                    ""
                };
                out.push(
                    Finding::new(
                        "diff/new-dependency",
                        severity,
                        format!("Neue Abhängigkeit `{value}` in {dep_field}{note}"),
                    )
                    .at_line(new_assign.line)
                    .mark_new(),
                );
            }
        }
    }

    // 3) Neue/geänderte Quellen.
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
                    format!("Neue/geänderte Quelle gegenüber der Vorversion: `{value}`"),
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
        let new = "a\nNEU1\nb\nNEU2\nc\n";
        let added = added_lines(old, new);
        assert!(added.contains(&2)); // NEU1
        assert!(added.contains(&4)); // NEU2
        assert!(!added.contains(&1)); // a unverändert
    }

    #[test]
    fn analyze_changes_flags_new_install_hook_and_runtime_dep() {
        let old = parser::parse("pkgname=x\ndepends=(python)\nsource=()\n").unwrap();
        let new = parser::parse(
            "pkgname=x\ndepends=('bun' python)\ninstall=x.install\nsource=()\n",
        )
        .unwrap();

        let findings = analyze_changes(&old, &new);
        let ids: Vec<_> = findings.iter().map(|f| f.rule_id).collect();
        assert!(ids.contains(&"diff/new-install-hook"));
        assert!(ids.contains(&"diff/new-dependency"));

        // Der neue bun-Dep muss Medium sein (Runtime), und alle Diff-Funde
        // sind als neu markiert.
        let bun = findings
            .iter()
            .find(|f| f.rule_id == "diff/new-dependency" && f.message.contains("bun"))
            .expect("bun-Fund");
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
