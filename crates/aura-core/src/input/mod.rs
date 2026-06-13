//! Obtaining the PKGBUILD to inspect from various sources.

pub mod aur;
pub mod local;
pub mod stdin;

/// A loaded PKGBUILD together with any shipped extra scripts.
pub struct LoadedPkgbuild {
    /// Source label for the report.
    pub source_name: String,
    /// Raw PKGBUILD content.
    pub content: String,
    /// Extra scripts (e.g. `.install`) that may run as root: (name, content).
    pub extra_scripts: Vec<(String, String)>,
}
