//! Privilege and system-tampering rules.

use std::sync::LazyLock;

use regex::Regex;

use super::super::rule::Finding;
use super::super::severity::Severity;
use super::super::ScanContext;
use super::scan_regex;

/// Commands that typically write/modify.
const WRITE_COMMANDS: [&str; 14] = [
    "install", "cp", "mv", "ln", "dd", "tee", "mkdir", "rmdir", "rm", "touch", "chmod", "chown",
    "chgrp", "mknod",
];

/// Absolute system paths a PKGBUILD should not write to directly (write targets
/// belong under `$pkgdir`).
static SENSITIVE_ABS_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^/(etc|usr|bin|sbin|boot|lib|lib64|opt|root|srv|var|home)(/|$)")
        .expect("valid regex")
});

/// A write redirection into a system path, e.g. `> /etc/...`.
static REDIRECT_TO_SYSTEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#">>?\s*['"]?(/(?:etc|usr|bin|sbin|boot|lib|opt|root|var)/)"#).expect("valid regex")
});

/// Clearly security-critical targets (backdoor/persistence).
static SENSITIVE_TARGET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(/etc/sudoers|/etc/shadow|/etc/passwd|authorized_keys|ld\.so\.preload|/etc/cron|\bcrontab\b)",
    )
    .expect("valid regex")
});

/// setuid/setgid bit via chmod.
static SETUID_ARG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([ugoa]*\+s|[2467][0-7]{3})$").expect("valid regex"));

fn refers_to_destdir(s: &str) -> bool {
    s.contains("$pkgdir")
        || s.contains("${pkgdir")
        || s.contains("$srcdir")
        || s.contains("${srcdir")
        || s.contains("$DESTDIR")
        || s.contains("${DESTDIR")
}

pub fn sudo_in_build(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = Vec::new();
    for (func, cmd) in ctx.model.all_commands() {
        if cmd.name == "sudo" || cmd.name == "su" || cmd.name == "doas" {
            let where_ = func.unwrap_or("(top-level)");
            out.push(
                Finding::new(
                    "privilege/sudo-in-build",
                    Severity::High,
                    format!(
                        "`{}` is invoked in {where_} — build functions should not request root privileges",
                        cmd.name
                    ),
                )
                .at_line(cmd.line)
                .with_snippet(&cmd.text),
            );
        }
    }
    out
}

pub fn write_outside_destdir(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = Vec::new();

    // 1) Write commands with an absolute system path as an argument.
    for (func, cmd) in ctx.model.all_commands() {
        if !WRITE_COMMANDS.contains(&cmd.name.as_str()) {
            continue;
        }
        for arg in &cmd.args {
            let is_system_path = SENSITIVE_ABS_PATH.is_match(arg)
                || arg.starts_with('~')
                || arg.starts_with("$HOME")
                || arg.starts_with("${HOME");
            if is_system_path && !refers_to_destdir(arg) {
                let where_ = func.unwrap_or("(top-level)");
                out.push(
                    Finding::new(
                        "privilege/write-outside-destdir",
                        Severity::High,
                        format!(
                            "`{}` writes in {where_} to `{arg}` — outside of $pkgdir/$srcdir",
                            cmd.name
                        ),
                    )
                    .at_line(cmd.line)
                    .with_snippet(&cmd.text),
                );
                break; // one finding per command is enough
            }
        }
    }

    // 2) Redirections into system paths (not captured by the AST command model).
    out.extend(scan_regex(
        ctx,
        &REDIRECT_TO_SYSTEM,
        "privilege/write-outside-destdir",
        Severity::High,
        "Redirection writes to a system path outside of $pkgdir",
    ));

    out
}

pub fn sensitive_target(ctx: &ScanContext) -> Vec<Finding> {
    // Like scan_regex, but lines that address the sensitive path under
    // $pkgdir/$srcdir are skipped — that is legitimate packaging
    // (e.g. `install ... "$pkgdir"/etc/cron.daily/foo`), not tampering with the
    // running system.
    let mut out = Vec::new();
    for (script, content) in ctx.all_scripts() {
        for (idx, line) in content.lines().enumerate() {
            let code = super::strip_comment(line);
            if SENSITIVE_TARGET.is_match(code) && !refers_to_destdir(code) {
                let msg = "Access to a security-critical system file (possible backdoor/persistence)";
                let msg = if script == "PKGBUILD" {
                    msg.to_string()
                } else {
                    format!("{msg} (in {script})")
                };
                out.push(
                    Finding::new("privilege/sensitive-target", Severity::Critical, msg)
                        .at_line(idx + 1)
                        .with_snippet(line),
                );
            }
        }
    }
    out
}

pub fn setuid(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = Vec::new();
    for (func, cmd) in ctx.model.all_commands() {
        if cmd.name != "chmod" {
            continue;
        }
        if cmd.args.iter().any(|a| SETUID_ARG.is_match(a)) {
            let where_ = func.unwrap_or("(top-level)");
            out.push(
                Finding::new(
                    "privilege/setuid",
                    Severity::High,
                    format!("`chmod` sets the setuid/setgid bit in {where_}"),
                )
                .at_line(cmd.line)
                .with_snippet(&cmd.text),
            );
        }
    }
    out
}

pub fn install_hook(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = Vec::new();
    for (name, content) in &ctx.extra_scripts {
        let has_hook = ["post_install", "pre_install", "post_upgrade", "pre_upgrade", "post_remove", "pre_remove"]
            .iter()
            .any(|h| content.contains(h));
        if has_hook {
            out.push(Finding::new(
                "privilege/install-hook",
                Severity::Low,
                format!(
                    "Install hook `{name}` runs with root privileges on (un)installation — review its content"
                ),
            ));
        }
    }
    out
}
