//! SSRF-guarded fetching of a PKGBUILD from a user-supplied URL.
//!
//! Because this server may be public, the URL fetch is deliberately
//! restrictive: **https only**, host must be on an allowlist of known
//! code-hosting domains, redirects are not followed, and the response is capped
//! in size and time. This keeps the feature from being abused to reach internal
//! services (cloud metadata, localhost, private ranges).

use std::time::Duration;

use anyhow::{bail, Context, Result};
use url::Url;

/// Default hosts we are willing to fetch from. Overridable via the
/// `AURA_WEB_URL_ALLOWLIST` env var (comma-separated, replaces this list).
const DEFAULT_ALLOWLIST: [&str; 5] = [
    "aur.archlinux.org",
    "raw.githubusercontent.com",
    "gitlab.com",
    "codeberg.org",
    "git.sr.ht",
];

/// Maximum bytes read from an upstream response (PKGBUILDs are tiny).
const MAX_BYTES: u64 = 512 * 1024;
/// Per-request timeout for the upstream fetch.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Returns the active host allowlist (env override or the built-in default).
pub fn allowlist() -> Vec<String> {
    match std::env::var("AURA_WEB_URL_ALLOWLIST") {
        Ok(v) if !v.trim().is_empty() => v
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => DEFAULT_ALLOWLIST.iter().map(|s| s.to_string()).collect(),
    }
}

/// Validates the URL against the SSRF policy (https + allowlisted host).
fn validate_url(raw: &str, allow: &[String]) -> Result<Url> {
    let url = Url::parse(raw).context("invalid URL")?;
    if url.scheme() != "https" {
        bail!("only https:// URLs are allowed");
    }
    let host = url
        .host_str()
        .context("URL has no host")?
        .to_ascii_lowercase();
    if !allow.contains(&host) {
        bail!(
            "host `{host}` is not on the allowlist (allowed: {})",
            allow.join(", ")
        );
    }
    Ok(url)
}

/// Fetches the URL as text after validating it against the SSRF policy.
pub fn fetch_pkgbuild(raw: &str) -> Result<String> {
    let url = validate_url(raw, &allowlist())?;

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(FETCH_TIMEOUT))
        .max_redirects(0) // do not follow redirects off the allowlist
        .user_agent("aura-web/0.1 (PKGBUILD security scanner)")
        .build()
        .into();

    let mut resp = agent
        .get(url.as_str())
        .call()
        .with_context(|| format!("failed to fetch {url}"))?;

    // With redirects disabled a 3xx is returned as-is; only accept 2xx.
    if !resp.status().is_success() {
        bail!("upstream returned HTTP {}", resp.status().as_u16());
    }

    let text = resp
        .body_mut()
        .with_config()
        .limit(MAX_BYTES)
        .read_to_string()
        .with_context(|| format!("failed to read response (max {MAX_BYTES} bytes)"))?;
    Ok(text)
}

/// If `raw` is an AUR package URL, extract the package name so the caller can
/// reuse the regular AUR fetch path.
pub fn detect_aur_package(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    if !url.host_str()?.eq_ignore_ascii_case("aur.archlinux.org") {
        return None;
    }
    // .../packages/<name>
    if let Some(mut segs) = url.path_segments()
        && segs.next() == Some("packages")
        && let Some(name) = segs.next()
        && !name.is_empty()
    {
        return Some(name.to_string());
    }
    // .../cgit/aur.git/plain/PKGBUILD?h=<name>
    if let Some((_, name)) = url.query_pairs().find(|(k, _)| k == "h")
        && !name.is_empty()
    {
        return Some(name.into_owned());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dl() -> Vec<String> {
        DEFAULT_ALLOWLIST.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn rejects_non_https() {
        assert!(validate_url("http://aur.archlinux.org/x", &dl()).is_err());
        assert!(validate_url("file:///etc/passwd", &dl()).is_err());
    }

    #[test]
    fn rejects_non_allowlisted_hosts() {
        assert!(validate_url("https://localhost/x", &dl()).is_err());
        assert!(validate_url("https://169.254.169.254/latest/meta-data", &dl()).is_err());
        assert!(validate_url("https://evil.example/PKGBUILD", &dl()).is_err());
    }

    #[test]
    fn accepts_allowlisted_host() {
        assert!(validate_url("https://raw.githubusercontent.com/u/r/main/PKGBUILD", &dl()).is_ok());
        // Case-insensitive host comparison.
        assert!(validate_url("https://RAW.githubusercontent.com/x", &dl()).is_ok());
    }

    #[test]
    fn detects_aur_package_names() {
        assert_eq!(
            detect_aur_package("https://aur.archlinux.org/packages/google-chrome"),
            Some("google-chrome".to_string())
        );
        assert_eq!(
            detect_aur_package("https://aur.archlinux.org/cgit/aur.git/plain/PKGBUILD?h=cpuset"),
            Some("cpuset".to_string())
        );
        assert_eq!(
            detect_aur_package("https://raw.githubusercontent.com/u/r/main/PKGBUILD"),
            None
        );
    }
}
