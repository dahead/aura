//! PKGBUILD aus einer lokalen Datei oder einem Verzeichnis laden.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use super::LoadedPkgbuild;

/// Lädt das PKGBUILD aus `path`.
///
/// - Ist `path` ein Verzeichnis, wird die darin liegende `PKGBUILD`-Datei genutzt.
/// - Ist `path` eine Datei, wird sie direkt gelesen.
///
/// In beiden Fällen werden im selben Verzeichnis liegende `*.install`-Dateien als
/// Zusatzskripte eingelesen.
pub fn load(path: &Path) -> Result<LoadedPkgbuild> {
    let pkgbuild_path = if path.is_dir() {
        let candidate = path.join("PKGBUILD");
        if !candidate.is_file() {
            bail!("kein PKGBUILD in Verzeichnis {} gefunden", path.display());
        }
        candidate
    } else {
        path.to_path_buf()
    };

    let content = std::fs::read_to_string(&pkgbuild_path)
        .with_context(|| format!("PKGBUILD {} konnte nicht gelesen werden", pkgbuild_path.display()))?;

    let dir = pkgbuild_path.parent().unwrap_or(Path::new("."));
    let extra_scripts = collect_install_scripts(dir);

    Ok(LoadedPkgbuild {
        source_name: pkgbuild_path.display().to_string(),
        content,
        extra_scripts,
    })
}

/// Sammelt `*.install`-Dateien aus dem Verzeichnis.
fn collect_install_scripts(dir: &Path) -> Vec<(String, String)> {
    let mut scripts = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return scripts;
    };
    for entry in entries.flatten() {
        let p: PathBuf = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("install")
            && let Ok(content) = std::fs::read_to_string(&p)
        {
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("install")
                .to_string();
            scripts.push((name, content));
        }
    }
    scripts
}
