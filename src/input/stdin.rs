//! PKGBUILD-Inhalt von stdin lesen.

use std::io::Read;

use anyhow::{Context, Result};

use super::LoadedPkgbuild;

/// Liest den gesamten stdin-Inhalt als PKGBUILD.
pub fn load() -> Result<LoadedPkgbuild> {
    let mut content = String::new();
    std::io::stdin()
        .read_to_string(&mut content)
        .context("stdin konnte nicht gelesen werden")?;
    Ok(LoadedPkgbuild {
        source_name: "<stdin>".to_string(),
        content,
        extra_scripts: Vec::new(),
    })
}
