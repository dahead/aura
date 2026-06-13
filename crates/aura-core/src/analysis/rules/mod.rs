//! Rule catalog v1 and the registration of all rules.

mod exfil;
mod integrity;
mod privilege;
mod rce;
mod supplychain;

use regex::Regex;

use super::rule::{Finding, Rule};
use super::severity::Severity;
use super::ScanContext;

/// Adapter that lets a free function be used as a [`Rule`] — keeps the rule
/// catalog compact without a dedicated struct per rule.
pub struct FnRule {
    id: &'static str,
    description: &'static str,
    func: fn(&ScanContext) -> Vec<Finding>,
}

impl Rule for FnRule {
    fn id(&self) -> &'static str {
        self.id
    }
    fn description(&self) -> &'static str {
        self.description
    }
    fn check(&self, ctx: &ScanContext) -> Vec<Finding> {
        (self.func)(ctx)
    }
}

const fn rule(
    id: &'static str,
    description: &'static str,
    func: fn(&ScanContext) -> Vec<Finding>,
) -> FnRule {
    FnRule {
        id,
        description,
        func,
    }
}

/// All active rules.
pub fn all_rules() -> Vec<Box<dyn Rule>> {
    vec![
        // Remote code execution
        Box::new(rule(
            "rce/pipe-to-shell",
            "Download piped directly into a shell (curl|sh)",
            rce::pipe_to_shell,
        )),
        Box::new(rule(
            "rce/decode-to-shell",
            "Decoded/obfuscated data piped into a shell",
            rce::decode_to_shell,
        )),
        Box::new(rule("rce/eval", "Use of eval", rce::eval_usage)),
        Box::new(rule(
            "rce/reverse-shell",
            "Reverse-shell or backdoor pattern",
            rce::reverse_shell,
        )),
        // Source integrity
        Box::new(rule(
            "integrity/insecure-source-url",
            "source[] uses unencrypted http://",
            integrity::insecure_source_url,
        )),
        Box::new(rule(
            "integrity/skip-checksum",
            "Checksum set to SKIP for a downloaded source",
            integrity::skip_checksum,
        )),
        Box::new(rule(
            "integrity/unpinned-vcs",
            "VCS source without a pinned commit/tag",
            integrity::unpinned_vcs,
        )),
        // Privilege & system tampering
        Box::new(rule(
            "privilege/sudo-in-build",
            "sudo/su inside a build function",
            privilege::sudo_in_build,
        )),
        Box::new(rule(
            "privilege/write-outside-destdir",
            "Write outside of $pkgdir/$srcdir",
            privilege::write_outside_destdir,
        )),
        Box::new(rule(
            "privilege/sensitive-target",
            "Tampering with security-critical system files",
            privilege::sensitive_target,
        )),
        Box::new(rule(
            "privilege/setuid",
            "Setting the setuid/setgid bit",
            privilege::setuid,
        )),
        Box::new(rule(
            "privilege/install-hook",
            "Package contains an install hook (runs as root)",
            privilege::install_hook,
        )),
        // Supply chain
        Box::new(rule(
            "supplychain/runtime-package-install",
            "Package manager (npm/bun/pip/…) installs packages from the network at build/install time",
            supplychain::runtime_package_install,
        )),
        // Network & exfiltration
        Box::new(rule(
            "net/network-in-package",
            "Network access in the package() function",
            exfil::network_in_package,
        )),
        Box::new(rule(
            "exfil/env-to-remote",
            "Sending environment/credentials to a remote host",
            exfil::env_to_remote,
        )),
    ]
}

// ---------------------------------------------------------------------------
// Shared helpers for regex- and model-based rules
// ---------------------------------------------------------------------------

/// Scans every line of all scripts (PKGBUILD + extra scripts) with `re` and
/// produces one finding per match. For extra scripts the script name is
/// appended to the message.
pub(crate) fn scan_regex(
    ctx: &ScanContext,
    re: &Regex,
    rule_id: &'static str,
    severity: Severity,
    message: &str,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for (script, content) in ctx.all_scripts() {
        for (idx, line) in content.lines().enumerate() {
            if re.is_match(line) {
                let msg = if script == "PKGBUILD" {
                    message.to_string()
                } else {
                    format!("{message} (in {script})")
                };
                out.push(
                    Finding::new(rule_id, severity, msg)
                        .at_line(idx + 1)
                        .with_snippet(line),
                );
            }
        }
    }
    out
}

/// Returns all assignments whose name starts with `source` (including
/// architecture-specific variants like `source_x86_64`).
pub(crate) fn source_assignments<'a>(
    ctx: &'a ScanContext,
) -> impl Iterator<Item = &'a crate::parser::Assignment> {
    ctx.model
        .assignments
        .iter()
        .filter(|a| a.name == "source" || a.name.starts_with("source_"))
}
