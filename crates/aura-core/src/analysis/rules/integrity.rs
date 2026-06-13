//! Source-integrity rules.

use super::super::rule::Finding;
use super::super::severity::Severity;
use super::super::ScanContext;
use super::source_assignments;

const VCS_PREFIXES: [&str; 5] = ["git+", "svn+", "hg+", "bzr+", "fossil+"];

/// Strips a possible `name::` rename prefix from a source entry.
fn strip_rename(value: &str) -> &str {
    match value.split_once("::") {
        Some((_, rest)) => rest,
        None => value,
    }
}

fn is_vcs(url: &str) -> bool {
    VCS_PREFIXES.iter().any(|p| url.starts_with(p))
}

fn is_remote_non_vcs(url: &str) -> bool {
    !is_vcs(url)
        && (url.starts_with("http://")
            || url.starts_with("https://")
            || url.starts_with("ftp://"))
}

/// Scalar PKGBUILD variables (`pkgname`, `pkgver`, `url`, custom `_*`, …).
fn scalar_vars(ctx: &ScanContext) -> Vec<(String, String)> {
    ctx.model
        .assignments
        .iter()
        .filter(|a| !a.is_array)
        .filter_map(|a| a.values.first().map(|v| (a.name.clone(), v.clone())))
        .collect()
}

/// Expands `$name` / `${name}` using the scalar variables, a few passes deep so
/// that variables referencing other variables (e.g. `url` containing
/// `$pkgname`) resolve. Unknown variables are left untouched.
fn expand(value: &str, vars: &[(String, String)]) -> String {
    let mut s = value.to_string();
    for _ in 0..3 {
        let next = expand_once(&s, vars);
        if next == s {
            break;
        }
        s = next;
    }
    s
}

/// Single expansion pass. Reads a full `$name`/`${name}` identifier token (so a
/// short variable like `ver` never matches inside a longer name like `version`)
/// and substitutes it; unknown names are copied through unchanged.
fn expand_once(s: &str, vars: &[(String, String)]) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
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
            if !name.is_empty()
                && closed
                && let Some(v) = vars.iter().find(|(k, _)| *k == name).map(|(_, v)| v)
            {
                out.push_str(v);
                i = if braced { j + 1 } else { j };
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Whether a source entry is a downloaded (non-VCS) artifact for which a
/// checksum is meaningful. Uses variable expansion, and falls back to the
/// `name::` rename convention (which only ever marks a download/VCS) when the
/// scheme cannot be resolved statically (e.g. `$pkgver` set by a `pkgver()`).
fn is_downloaded_source(original: &str, vars: &[(String, String)]) -> bool {
    let expanded = expand(original, vars);
    let stripped = strip_rename(&expanded);
    if is_remote_non_vcs(stripped) {
        return true;
    }
    original.contains("::") && !is_vcs(stripped)
}

pub fn insecure_source_url(ctx: &ScanContext) -> Vec<Finding> {
    let vars = scalar_vars(ctx);
    let mut out = Vec::new();
    for a in source_assignments(ctx) {
        for value in &a.values {
            let url = expand(value, &vars);
            let url = strip_rename(&url);
            // Also catch http:// inside git+http://.
            if url.starts_with("http://")
                || url.starts_with("git+http://")
                || url.starts_with("ftp://")
            {
                out.push(
                    Finding::new(
                        "integrity/insecure-source-url",
                        Severity::Medium,
                        format!("Source `{value}` uses an unencrypted connection (MITM risk)"),
                    )
                    .at_line(a.line)
                    .with_snippet(value),
                );
            }
        }
    }
    out
}

pub fn skip_checksum(ctx: &ScanContext) -> Vec<Finding> {
    let vars = scalar_vars(ctx);
    // Is there a downloaded non-VCS source for which a checksum would make sense?
    let has_remote_tarball = source_assignments(ctx)
        .flat_map(|a| a.values.iter())
        .any(|v| is_downloaded_source(v, &vars));

    if !has_remote_tarball {
        return Vec::new();
    }

    let mut out = Vec::new();
    for a in &ctx.model.assignments {
        if a.name.ends_with("sums") && a.values.iter().any(|v| v.eq_ignore_ascii_case("SKIP")) {
            out.push(
                // Low severity: SKIP on a downloaded source is a genuine
                // integrity gap, but extremely common in legitimate AUR packages
                // (e.g. GitHub archive tarballs), so it is informational rather
                // than an alarm.
                Finding::new(
                    "integrity/skip-checksum",
                    Severity::Low,
                    format!(
                        "`{}` contains SKIP — the integrity check for a downloaded source is disabled",
                        a.name
                    ),
                )
                .at_line(a.line),
            );
        }
    }
    out
}

pub fn unpinned_vcs(ctx: &ScanContext) -> Vec<Finding> {
    let vars = scalar_vars(ctx);
    let mut out = Vec::new();
    for a in source_assignments(ctx) {
        for value in &a.values {
            let url = expand(value, &vars);
            let url = strip_rename(&url);
            if is_vcs(url) {
                let pinned = url.contains("#commit=") || url.contains("#tag=");
                if !pinned {
                    out.push(
                        Finding::new(
                            "integrity/unpinned-vcs",
                            Severity::Low,
                            format!(
                                "VCS source `{value}` is not pinned to a commit/tag — its content can change"
                            ),
                        )
                        .at_line(a.line)
                        .with_snippet(value),
                    );
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ScanContext, analysis, parser};

    fn findings(src: &str) -> Vec<Finding> {
        let model = parser::parse(src).unwrap();
        let ctx = ScanContext {
            source_name: "t".into(),
            raw: src,
            model,
            extra_scripts: Vec::new(),
        };
        analysis::analyze(&ctx).findings
    }

    fn has(src: &str, rule_id: &str) -> bool {
        findings(src).iter().any(|f| f.rule_id == rule_id)
    }

    #[test]
    fn expand_respects_variable_name_boundaries() {
        let vars = vec![("ver".to_string(), "1.0".to_string())];
        assert_eq!(expand("$ver", &vars), "1.0");
        assert_eq!(expand("${ver}sion", &vars), "1.0sion");
        // A longer, undefined name must not be clobbered by the shorter `ver`.
        assert_eq!(expand("$version", &vars), "$version");
        assert_eq!(expand("${version}", &vars), "${version}");
    }

    #[test]
    fn skip_checksum_fires_on_variable_composed_url() {
        // Scheme hidden in $url + rename, version unresolved — must still count.
        let src = "pkgname=foo\npkgver=1.0\nurl=\"https://github.com/u/foo\"\nsource=(\"$pkgname-$pkgver.tar.gz::$url/archive/v$pkgver.tar.gz\")\nsha256sums=('SKIP')\n";
        assert!(has(src, "integrity/skip-checksum"));
    }

    #[test]
    fn insecure_url_fires_when_scheme_in_variable() {
        let src = "pkgname=foo\npkgver=1.0\nurl=\"http://example.com/foo\"\nsource=(\"$url/foo-$pkgver.tar.gz\")\nsha256sums=('abc')\n";
        assert!(has(src, "integrity/insecure-source-url"));
    }

    #[test]
    fn skip_checksum_quiet_for_local_only_sources() {
        // No download (local file + SKIP for it) → no finding.
        let src = "pkgname=foo\nsource=('foo.patch')\nsha256sums=('SKIP')\n";
        assert!(!has(src, "integrity/skip-checksum"));
    }

    #[test]
    fn rename_without_resolvable_scheme_counts_as_download() {
        // pkgver from a function (no scalar) → $pkgver unresolved, but `::` rename marks a download.
        let src = "pkgname=foo\nurl=\"https://x/y\"\nsource=(\"foo::git_unrelated$pkgver\")\nsha256sums=('SKIP')\n";
        assert!(has(src, "integrity/skip-checksum"));
    }
}
