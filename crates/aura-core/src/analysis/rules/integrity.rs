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

pub fn insecure_source_url(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = Vec::new();
    for a in source_assignments(ctx) {
        for value in &a.values {
            let url = strip_rename(value);
            // Also catch http:// inside git+http://.
            if url.starts_with("http://") || url.starts_with("git+http://") || url.starts_with("ftp://")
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
    // Is there a downloaded non-VCS source for which a checksum would make sense?
    let has_remote_tarball = source_assignments(ctx)
        .flat_map(|a| a.values.iter())
        .any(|v| is_remote_non_vcs(strip_rename(v)));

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
    let mut out = Vec::new();
    for a in source_assignments(ctx) {
        for value in &a.values {
            let url = strip_rename(value);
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
