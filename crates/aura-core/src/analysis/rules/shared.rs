//! Domain helpers shared between the built-in rules and the external rule
//! engine: PKGBUILD variable expansion and `source[]` classification.
//!
//! Keeping this logic in one place is what lets a user-defined TOML rule
//! reproduce a built-in rule exactly — both call the same code.

use super::super::ScanContext;

pub(crate) const VCS_PREFIXES: [&str; 5] = ["git+", "svn+", "hg+", "bzr+", "fossil+"];

/// Strips a possible `name::` rename prefix from a source entry.
pub(crate) fn strip_rename(value: &str) -> &str {
    match value.split_once("::") {
        Some((_, rest)) => rest,
        None => value,
    }
}

pub(crate) fn is_vcs(url: &str) -> bool {
    VCS_PREFIXES.iter().any(|p| url.starts_with(p))
}

pub(crate) fn is_remote_non_vcs(url: &str) -> bool {
    !is_vcs(url)
        && (url.starts_with("http://")
            || url.starts_with("https://")
            || url.starts_with("ftp://"))
}

/// Scalar PKGBUILD variables (`pkgname`, `pkgver`, `url`, custom `_*`, …).
pub(crate) fn scalar_vars(ctx: &ScanContext) -> Vec<(String, String)> {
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
pub(crate) fn expand(value: &str, vars: &[(String, String)]) -> String {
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
pub(crate) fn is_downloaded_source(original: &str, vars: &[(String, String)]) -> bool {
    let expanded = expand(original, vars);
    let stripped = strip_rename(&expanded);
    if is_remote_non_vcs(stripped) {
        return true;
    }
    original.contains("::") && !is_vcs(stripped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_respects_variable_name_boundaries() {
        let vars = vec![("ver".to_string(), "1.0".to_string())];
        assert_eq!(expand("$ver", &vars), "1.0");
        assert_eq!(expand("${ver}sion", &vars), "1.0sion");
        // A longer, undefined name must not be clobbered by the shorter `ver`.
        assert_eq!(expand("$version", &vars), "$version");
        assert_eq!(expand("${version}", &vars), "${version}");
    }
}
