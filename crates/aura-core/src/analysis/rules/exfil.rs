//! Rules for network access and data exfiltration.

use std::sync::LazyLock;

use regex::Regex;

use super::super::rule::Finding;
use super::super::severity::Severity;
use super::super::ScanContext;
use super::scan_regex;

/// Whether a command actually accesses the network. For VCS tools only the
/// network-accessing subcommands count (e.g. `git clone`, not `git describe`),
/// so local metadata calls inside `$(...)` do not raise false positives.
fn is_network_command(cmd: &crate::parser::Command) -> bool {
    match cmd.name.as_str() {
        "git" => cmd
            .args
            .iter()
            .any(|a| matches!(a.as_str(), "clone" | "fetch" | "pull" | "push" | "remote" | "submodule" | "ls-remote")),
        "hg" => cmd
            .args
            .iter()
            .any(|a| matches!(a.as_str(), "clone" | "pull" | "push" | "fetch" | "incoming" | "outgoing")),
        "svn" => cmd
            .args
            .iter()
            .any(|a| matches!(a.as_str(), "checkout" | "co" | "export" | "update" | "up" | "switch")),
        "curl" | "wget" | "scp" | "rsync" | "ftp" | "nc" | "ncat" => true,
        _ => false,
    }
}

/// Environment/secrets piped to a remote host.
static EXFIL_PIPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:\b(?:env|printenv)\b[^|\n]*\||(?:\.ssh/|id_rsa|\.aws/|\.gnupg|\.netrc|/etc/passwd|/etc/shadow)[^|\n]*\|)\s*(?:curl|wget|nc|ncat|ssh|nslookup)\b",
    )
    .expect("valid regex")
});

/// curl/wget uploading environment/secrets as data.
static EXFIL_UPLOAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:curl|wget)\b[^\n]*(?:-d|--data(?:-binary|-raw)?|-F|--form|-T|--upload-file)\b[^\n]*(?:\$\(\s*env|\$HOME/\.ssh|/\.ssh/|id_rsa|\$\(\s*cat)",
    )
    .expect("valid regex")
});

pub fn network_in_package(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = Vec::new();
    for func in ctx.model.functions.iter().filter(|f| f.name == "package") {
        for cmd in &func.commands {
            if is_network_command(cmd) {
                out.push(
                    Finding::new(
                        "net/network-in-package",
                        Severity::Medium,
                        format!(
                            "`{}` accesses the network in package() — packaging should not download anything",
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser;

    fn ctx_for(src: &str) -> ScanContext<'_> {
        ScanContext {
            source_name: "t".into(),
            raw: src,
            model: parser::parse(src).unwrap(),
            extra_scripts: Vec::new(),
        }
    }

    #[test]
    fn local_git_subcommand_does_not_fire() {
        let src = "package(){ local v=$(git describe --tags); echo \"$v\"; }\n";
        assert!(network_in_package(&ctx_for(src)).is_empty());
    }

    #[test]
    fn network_git_subcommand_fires() {
        let src = "package(){ git clone https://example.com/x; }\n";
        assert_eq!(network_in_package(&ctx_for(src)).len(), 1);
    }

    #[test]
    fn curl_in_package_fires() {
        let src = "package(){ curl -O https://example.com/x; }\n";
        assert_eq!(network_in_package(&ctx_for(src)).len(), 1);
    }
}

pub fn env_to_remote(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = scan_regex(
        ctx,
        &EXFIL_PIPE,
        "exfil/env-to-remote",
        Severity::High,
        "Environment variables/secrets are sent to a remote host",
    );
    out.extend(scan_regex(
        ctx,
        &EXFIL_UPLOAD,
        "exfil/env-to-remote",
        Severity::High,
        "Uploading environment/secrets to a remote host",
    ));
    out
}
