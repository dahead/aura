//! Reading PKGBUILD content from stdin.

use std::io::Read;

use anyhow::{Context, Result};

use super::LoadedPkgbuild;

/// Reads the entire stdin content as a PKGBUILD.
pub fn load() -> Result<LoadedPkgbuild> {
    let mut content = String::new();
    std::io::stdin()
        .read_to_string(&mut content)
        .context("failed to read stdin")?;
    Ok(LoadedPkgbuild {
        source_name: "<stdin>".to_string(),
        content,
        extra_scripts: Vec::new(),
    })
}
