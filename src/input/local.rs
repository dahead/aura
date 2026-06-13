//! Loading a PKGBUILD from a local file or directory.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use super::LoadedPkgbuild;

/// Loads the PKGBUILD from `path`.
///
/// - If `path` is a directory, the `PKGBUILD` file inside it is used.
/// - If `path` is a file, it is read directly.
///
/// In both cases, `*.install` files in the same directory are read as extra
/// scripts.
pub fn load(path: &Path) -> Result<LoadedPkgbuild> {
    let pkgbuild_path = if path.is_dir() {
        let candidate = path.join("PKGBUILD");
        if !candidate.is_file() {
            bail!("no PKGBUILD found in directory {}", path.display());
        }
        candidate
    } else {
        path.to_path_buf()
    };

    let content = std::fs::read_to_string(&pkgbuild_path)
        .with_context(|| format!("failed to read PKGBUILD {}", pkgbuild_path.display()))?;

    let dir = pkgbuild_path.parent().unwrap_or(Path::new("."));
    let extra_scripts = collect_install_scripts(dir);

    Ok(LoadedPkgbuild {
        source_name: pkgbuild_path.display().to_string(),
        content,
        extra_scripts,
    })
}

/// Collects `*.install` files from the directory.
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
