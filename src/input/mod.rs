//! Beschaffung des zu prüfenden PKGBUILD aus verschiedenen Quellen.

pub mod aur;
pub mod local;
pub mod stdin;

/// Ein geladenes PKGBUILD samt evtl. mitgelieferter Zusatzskripte.
pub struct LoadedPkgbuild {
    /// Bezeichnung der Quelle für den Report.
    pub source_name: String,
    /// Roher PKGBUILD-Inhalt.
    pub content: String,
    /// Zusatzskripte (z.B. `.install`), die als root laufen können: (Name, Inhalt).
    pub extra_scripts: Vec<(String, String)>,
}
