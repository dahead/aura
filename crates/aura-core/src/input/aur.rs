//! Loading a PKGBUILD from the AUR by package name.

use std::time::Duration;

use anyhow::{bail, Context, Result};
use regex::Regex;

use super::LoadedPkgbuild;

const AUR_PLAIN_BASE: &str = "https://aur.archlinux.org/cgit/aur.git/plain";
const AUR_SNAPSHOT_BASE: &str = "https://aur.archlinux.org/cgit/aur.git/snapshot";
/// Cap on the downloaded snapshot tarball size.
const SNAPSHOT_MAX: u64 = 16 * 1024 * 1024;

/// Loads package `pkg` from the AUR.
///
/// Primary path: download the snapshot tarball, which bundles the PKGBUILD and
/// **all** install scripts, and scan them together. Falls back to fetching the
/// plain PKGBUILD plus the single `install=` reference if the snapshot is
/// unavailable (e.g. a split package whose snapshot is named after its pkgbase).
pub fn load(pkg: &str) -> Result<LoadedPkgbuild> {
    if pkg.is_empty() || pkg.contains('/') {
        bail!("invalid package name: {pkg:?}");
    }
    let agent = build_agent();

    match load_snapshot(&agent, pkg) {
        Ok(loaded) => Ok(loaded),
        Err(_) => load_plain(&agent, pkg),
    }
}

/// Downloads and extracts the AUR snapshot tarball.
fn load_snapshot(agent: &ureq::Agent, pkg: &str) -> Result<LoadedPkgbuild> {
    let url = format!("{AUR_SNAPSHOT_BASE}/{pkg}.tar.gz");
    let bytes = fetch_bytes(agent, &url)
        .with_context(|| format!("failed to load the AUR snapshot for `{pkg}`"))?;
    crate::archive::load_archive(format!("aur:{pkg}"), &bytes)
}

/// Fallback: fetch the plain PKGBUILD and the single referenced install file.
fn load_plain(agent: &ureq::Agent, pkg: &str) -> Result<LoadedPkgbuild> {
    let content = fetch(agent, &plain_url("PKGBUILD", pkg))
        .with_context(|| format!("failed to load the PKGBUILD for AUR package `{pkg}`"))?;

    let extra_scripts = match detect_install_file(&content, pkg) {
        Some(filename) => match fetch(agent, &plain_url(&filename, pkg)) {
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

fn fetch_bytes(agent: &ureq::Agent, url: &str) -> Result<Vec<u8>> {
    match agent.get(url).call() {
        Ok(mut resp) => resp
            .body_mut()
            .with_config()
            .limit(SNAPSHOT_MAX)
            .read_to_vec()
            .context("failed to read the response"),
        Err(ureq::Error::StatusCode(404)) => {
            bail!("not found in the AUR (HTTP 404): {url}")
        }
        Err(e) => Err(e).context("HTTP request failed"),
    }
}

/// Reads the value of `install=` from the PKGBUILD and resolves any variables
/// in it (`$pkgname`, `$pkgbase`, custom `_*`).
fn detect_install_file(content: &str, pkg: &str) -> Option<String> {
    let re = Regex::new(r#"(?m)^\s*install=['"]?([^'"\s]+)"#).ok()?;
    let raw = re.captures(content)?.get(1)?.as_str();
    Some(expand_install_vars(raw, content, pkg))
}

/// Resolves `$name`/`${name}` tokens in an `install=` value using scalar
/// assignments found in the PKGBUILD, falling back to the package name for
/// `pkgname`/`pkgbase` (e.g. split packages whose `pkgname` is an array).
fn expand_install_vars(value: &str, content: &str, pkg: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::with_capacity(value.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' && i + 1 < chars.len() {
            let braced = chars[i + 1] == '{';
            let start = if braced { i + 2 } else { i + 1 };
            let mut j = start;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            let name: String = chars[start..j].iter().collect();
            let closed = !braced || (j < chars.len() && chars[j] == '}');
            if !name.is_empty() && closed {
                let resolved = scalar_value(content, &name).or_else(|| {
                    (name == "pkgname" || name == "pkgbase").then(|| pkg.to_string())
                });
                if let Some(v) = resolved {
                    out.push_str(&v);
                    i = if braced { j + 1 } else { j };
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Looks up a scalar variable assignment in the PKGBUILD text. Array
/// assignments (`name=(...)`) are intentionally not matched.
fn scalar_value(content: &str, name: &str) -> Option<String> {
    let re = Regex::new(&format!(
        r#"(?m)^\s*{}=['"]?([^'"\s()]+)"#,
        regex::escape(name)
    ))
    .ok()?;
    re.captures(content)?.get(1).map(|m| m.as_str().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_pkgbase_in_install() {
        let content = "pkgbase=foo\npkgname=(foo-a foo-b)\ninstall=$pkgbase.install\n";
        assert_eq!(detect_install_file(content, "foo"), Some("foo.install".into()));
    }

    #[test]
    fn resolves_custom_var_in_install() {
        let content = "_name=bar\npkgname=python-bar\ninstall=${_name}.install\n";
        assert_eq!(detect_install_file(content, "python-bar"), Some("bar.install".into()));
    }

    #[test]
    fn falls_back_to_pkg_for_array_pkgname() {
        let content = "pkgname=(a b)\ninstall=$pkgname.install\n";
        assert_eq!(detect_install_file(content, "a"), Some("a.install".into()));
    }

    #[test]
    fn literal_install_unchanged() {
        let content = "pkgname=foo\ninstall=foo.install\n";
        assert_eq!(detect_install_file(content, "foo"), Some("foo.install".into()));
    }
}
