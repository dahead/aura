//! Regeln zu Netzwerkzugriff und Datenabfluss (Exfiltration).

use std::sync::LazyLock;

use regex::Regex;

use super::super::rule::Finding;
use super::super::severity::Severity;
use super::super::ScanContext;
use super::scan_regex;

const NET_COMMANDS: [&str; 10] = [
    "curl", "wget", "git", "svn", "hg", "scp", "rsync", "ftp", "nc", "ncat",
];

/// Umgebung/Geheimnisse werden an einen entfernten Host gepiped.
static EXFIL_PIPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:\b(?:env|printenv)\b[^|\n]*\||(?:\.ssh/|id_rsa|\.aws/|\.gnupg|\.netrc|/etc/passwd|/etc/shadow)[^|\n]*\|)\s*(?:curl|wget|nc|ncat|ssh|nslookup)\b",
    )
    .expect("gültige Regex")
});

/// curl/wget lädt Umgebung/Geheimnisse als Daten hoch.
static EXFIL_UPLOAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:curl|wget)\b[^\n]*(?:-d|--data(?:-binary|-raw)?|-F|--form|-T|--upload-file)\b[^\n]*(?:\$\(\s*env|\$HOME/\.ssh|/\.ssh/|id_rsa|\$\(\s*cat)",
    )
    .expect("gültige Regex")
});

pub fn network_in_package(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = Vec::new();
    for func in ctx.model.functions.iter().filter(|f| f.name == "package") {
        for cmd in &func.commands {
            if NET_COMMANDS.contains(&cmd.name.as_str()) {
                out.push(
                    Finding::new(
                        "net/network-in-package",
                        Severity::Medium,
                        format!(
                            "`{}` greift in package() auf das Netzwerk zu — Paketierung sollte nichts herunterladen",
                            cmd.name
                        ),
                    )
                    .at_line(cmd.line)
                    .with_snippet(&cmd.text),
                );
            }
        }
    }
    out
}

pub fn env_to_remote(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = scan_regex(
        ctx,
        &EXFIL_PIPE,
        "exfil/env-to-remote",
        Severity::High,
        "Umgebungsvariablen/Geheimnisse werden an einen entfernten Host gesendet",
    );
    out.extend(scan_regex(
        ctx,
        &EXFIL_UPLOAD,
        "exfil/env-to-remote",
        Severity::High,
        "Hochladen von Umgebung/Geheimnissen an einen entfernten Host",
    ));
    out
}
