//! Loading a PKGBUILD from the AUR by package name.

use std::time::Duration;

use anyhow::{bail, Context, Result};
use regex::Regex;

use super::LoadedPkgbuild;

const AUR_PLAIN_BASE: &str = "https://aur.archlinux.org/cgit/aur.git/plain";

/// Loads the PKGBUILD (and the `.install` file, if any) of package `pkg` from the AUR.
pub fn load(pkg: &str) -> Result<LoadedPkgbuild> {
    if pkg.is_empty() || pkg.contains('/') {
        bail!("invalid package name: {pkg:?}");
    }
    let agent = build_agent();

    let content = fetch(&agent, &plain_url("PKGBUILD", pkg))
        .with_context(|| format!("failed to load the PKGBUILD for AUR package `{pkg}`"))?;

    let extra_scripts = match detect_install_file(&content, pkg) {
        Some(filename) => match fetch(&agent, &plain_url(&filename, pkg)) {
            Ok(install_content) => vec![(filename, install_content)],
            Err(_) => Vec::new(), // install file is optional — ignore if missing
        },
        None => Vec::new(),
    };

    Ok(LoadedPkgbuild {
        source_name: format!("aur:{pkg}"),
        content,
        extra_scripts,
    })
}

fn build_agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .user_agent("aura/0.1 (PKGBUILD security scanner)")
        .build();
    config.into()
}

fn plain_url(file: &str, pkg: &str) -> String {
    // URL-encoding is unnecessary for the characters allowed here (package/file names).
    format!("{AUR_PLAIN_BASE}/{file}?h={pkg}")
}

fn fetch(agent: &ureq::Agent, url: &str) -> Result<String> {
    match agent.get(url).call() {
        Ok(mut resp) => resp
            .body_mut()
            .read_to_string()
            .context("failed to read the response"),
        Err(ureq::Error::StatusCode(404)) => {
            bail!("not found in the AUR (HTTP 404): {url}")
        }
        Err(e) => Err(e).context("HTTP request failed"),
    }
}

/// Reads the value of `install=` from the PKGBUILD and substitutes `$pkgname`.
fn detect_install_file(content: &str, pkg: &str) -> Option<String> {
    let re = Regex::new(r#"(?m)^\s*install=['"]?([^'"\s]+)"#).ok()?;
    let raw = re.captures(content)?.get(1)?.as_str();
    let resolved = raw
        .replace("${pkgname}", pkg)
        .replace("$pkgname", pkg);
    Some(resolved)
}
