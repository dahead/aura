//! Regeln zu Privilegien und Systemmanipulation.

use std::sync::LazyLock;

use regex::Regex;

use super::super::rule::Finding;
use super::super::severity::Severity;
use super::super::ScanContext;
use super::scan_regex;

/// Kommandos, die typischerweise schreiben/verändern.
const WRITE_COMMANDS: [&str; 14] = [
    "install", "cp", "mv", "ln", "dd", "tee", "mkdir", "rmdir", "rm", "touch", "chmod", "chown",
    "chgrp", "mknod",
];

/// Absolute Systempfade, in die ein PKGBUILD nicht direkt schreiben sollte
/// (Schreibziele gehören unter `$pkgdir`).
static SENSITIVE_ABS_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^/(etc|usr|bin|sbin|boot|lib|lib64|opt|root|srv|var|home)(/|$)")
        .expect("gültige Regex")
});

/// Schreibende Umleitung in einen Systempfad, z.B. `> /etc/...`.
static REDIRECT_TO_SYSTEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#">>?\s*['"]?(/(?:etc|usr|bin|sbin|boot|lib|opt|root|var)/)"#).expect("gültige Regex")
});

/// Klar sicherheitskritische Ziele (Backdoor/Persistenz).
static SENSITIVE_TARGET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(/etc/sudoers|/etc/shadow|/etc/passwd|authorized_keys|ld\.so\.preload|/etc/cron|\bcrontab\b)",
    )
    .expect("gültige Regex")
});

/// setuid/setgid-Bit per chmod.
static SETUID_ARG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([ugoa]*\+s|[2467][0-7]{3})$").expect("gültige Regex"));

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
                        "`{}` wird in {where_} aufgerufen — Build-Funktionen sollten keine Root-Rechte anfordern",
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

    // 1) Schreibkommandos mit absolutem Systempfad als Argument.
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
                            "`{}` schreibt in {where_} nach `{arg}` — außerhalb von $pkgdir/$srcdir",
                            cmd.name
                        ),
                    )
                    .at_line(cmd.line)
                    .with_snippet(&cmd.text),
                );
                break; // ein Fund pro Kommando genügt
            }
        }
    }

    // 2) Umleitungen in Systempfade (vom AST-Kommando-Modell nicht erfasst).
    out.extend(scan_regex(
        ctx,
        &REDIRECT_TO_SYSTEM,
        "privilege/write-outside-destdir",
        Severity::High,
        "Umleitung schreibt in einen Systempfad außerhalb von $pkgdir",
    ));

    out
}

pub fn sensitive_target(ctx: &ScanContext) -> Vec<Finding> {
    // Wie scan_regex, aber Zeilen werden übersprungen, die den sensiblen Pfad
    // unter $pkgdir/$srcdir adressieren — das ist legitimes Packaging
    // (z.B. `install ... "$pkgdir"/etc/cron.daily/foo`), keine Manipulation des
    // laufenden Systems.
    let mut out = Vec::new();
    for (script, content) in ctx.all_scripts() {
        for (idx, line) in content.lines().enumerate() {
            if SENSITIVE_TARGET.is_match(line) && !refers_to_destdir(line) {
                let msg = "Zugriff auf eine sicherheitskritische Systemdatei (mögliche Backdoor/Persistenz)";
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
                    format!("`chmod` setzt in {where_} das setuid/setgid-Bit"),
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
                    "Install-Hook `{name}` läuft mit Root-Rechten bei (De-)Installation — Inhalt prüfen"
                ),
            ));
        }
    }
    out
}
