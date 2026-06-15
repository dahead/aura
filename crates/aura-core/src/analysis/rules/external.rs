//! External, user-defined rules loaded from TOML files.
//!
//! A rules file lists one or more `[[rule]]` tables. Each rule fires when **any**
//! of its matchers produces a hit (logical OR across `[[rule.match]]` blocks),
//! and within a matcher all conditions must hold (AND). The matcher kinds give a
//! user-defined rule the same expressive power as the built-ins — they share the
//! exact same engine code (AST inspection, `source[]` variable expansion,
//! de-obfuscation), so any built-in rule can be reproduced in TOML (see
//! `samples/rules/builtins.toml` and the parity test).
//!
//! Minimal rule (legacy form — a single regex over every line):
//!
//! ```toml
//! [[rule]]
//! id = "custom/telemetry-endpoint"
//! severity = "high"             # info | low | medium | high | critical
//! scope = "all"                 # all | pkgbuild | install-hook | package-fn
//! pattern = 'telemetry\.example\.com'
//! message = "Contacts a known telemetry endpoint"
//! ```
//!
//! Full form with explicit matcher blocks:
//!
//! ```toml
//! [[rule]]
//! id = "custom/no-sudo"
//! severity = "high"
//! severity_in_install_hook = "critical"  # optional: severity when the hit is in a .install hook
//! message = "sudo is invoked outside of fakeroot"
//!
//! [[rule.match]]
//! kind = "command"             # text | command | source | checksum | install-hook | obfuscation
//! names = ["sudo", "su", "doas"]
//! scope = "any"                # any | toplevel | package | build | prepare | check | pkgver
//! ```
//!
//! Matcher fields by kind:
//! * `text`        — `scope`, `pattern`, `exclude` (skip line if any matches),
//!   `requires` (script must contain all of these somewhere), `deobfuscate`
//!   (also scan the de-obfuscated copy; default `true`), `strip_comments`
//!   (ignore trailing `#` comments; default `true`), `once_per_script`.
//! * `command`     — `names`, `scope` (function selector), `arg_pattern` (any
//!   arg matches), `arg_exclude` (ignore an arg that matches this),
//!   `args_any_of` (an arg equals one of these exactly).
//! * `source`      — `url_pattern` (regex on the expanded, rename-stripped URL),
//!   `vcs_unpinned` (VCS source without `#commit=`/`#tag=`).
//! * `checksum`    — `requires_downloaded_source` (only flag `*sums = SKIP` when
//!   a downloaded source exists; default `true`).
//! * `install-hook`— `contains_any` (substring search in `.install` scripts).
//! * `obfuscation` — `scope`; reports ANSI-C/quote-split obfuscation and decodes
//!   it. `message` may contain `{decoded}`.
//!
//! `message` may contain the placeholders `{script}`, `{cmd}`, `{func}`,
//! `{arg}`, `{decoded}` which are substituted per finding.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::Deserialize;

use super::super::deobfuscate::{deobfuscate_line, deobfuscated_scripts, looks_obfuscated};
use super::super::rule::{Finding, Rule};
use super::super::severity::Severity;
use super::super::ScanContext;
use super::shared::{expand, is_downloaded_source, is_vcs, scalar_vars, strip_rename};
use super::{source_assignments, strip_comment};

// ---------------------------------------------------------------------------
// TOML schema
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RuleFile {
    #[serde(default)]
    rule: Vec<RuleSpec>,
}

#[derive(Deserialize)]
struct RuleSpec {
    id: String,
    description: Option<String>,
    severity: Severity,
    #[serde(default)]
    severity_in_install_hook: Option<Severity>,
    message: String,
    // Legacy single-matcher form: a top-level `pattern` (+ optional `scope`).
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    // Explicit matcher blocks.
    #[serde(default, rename = "match")]
    matchers: Vec<MatchSpec>,
}

/// A single matcher block. One flat struct (rather than a tagged enum) keeps the
/// TOML deserialization robust; `kind` selects which fields are meaningful and
/// is validated at compile time.
#[derive(Deserialize, Default)]
struct MatchSpec {
    #[serde(default = "default_kind")]
    kind: String,
    /// `text`/`obfuscation`: all|pkgbuild|install-hook|package-fn.
    /// `command`: a function selector (any|toplevel|package|build|…).
    #[serde(default)]
    scope: Option<String>,
    // text
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    requires: Vec<String>,
    #[serde(default)]
    deobfuscate: Option<bool>,
    #[serde(default)]
    strip_comments: Option<bool>,
    #[serde(default)]
    once_per_script: bool,
    // command
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    arg_pattern: Option<String>,
    #[serde(default)]
    arg_exclude: Option<String>,
    #[serde(default)]
    args_any_of: Vec<String>,
    // source
    #[serde(default)]
    url_pattern: Option<String>,
    #[serde(default)]
    vcs_unpinned: bool,
    // checksum
    #[serde(default)]
    requires_downloaded_source: Option<bool>,
    // install-hook
    #[serde(default)]
    contains_any: Vec<String>,
}

fn default_kind() -> String {
    "text".to_string()
}

/// Where a line-oriented matcher (`text`/`obfuscation`) is applied.
#[derive(Clone, Copy, Default, PartialEq)]
enum Scope {
    #[default]
    All,
    Pkgbuild,
    InstallHook,
    PackageFn,
}

fn parse_scope(s: &str) -> Result<Scope> {
    Ok(match s {
        "all" => Scope::All,
        "pkgbuild" => Scope::Pkgbuild,
        "install-hook" => Scope::InstallHook,
        "package-fn" => Scope::PackageFn,
        other => bail!("unknown scope `{other}` (use all|pkgbuild|install-hook|package-fn)"),
    })
}

// ---------------------------------------------------------------------------
// Compiled representation
// ---------------------------------------------------------------------------

enum CompiledMatch {
    Text {
        scope: Scope,
        re: Regex,
        exclude: Vec<Regex>,
        requires: Vec<Regex>,
        deobfuscate: bool,
        strip_comments: bool,
        once_per_script: bool,
    },
    Command {
        names: Vec<String>,
        scope: String,
        arg_pattern: Option<Regex>,
        arg_exclude: Option<Regex>,
        args_any_of: Vec<String>,
    },
    Source {
        url_pattern: Option<Regex>,
        vcs_unpinned: bool,
    },
    Checksum {
        requires_downloaded_source: bool,
    },
    InstallHook {
        contains_any: Vec<String>,
    },
    Obfuscation {
        scope: Scope,
    },
}

/// A compiled user-defined rule.
pub struct CompiledRule {
    id: String,
    description: String,
    severity: Severity,
    severity_in_install_hook: Option<Severity>,
    message: String,
    matchers: Vec<CompiledMatch>,
}

impl CompiledRule {
    /// Severity for a finding originating from `script` (escalated for hooks).
    fn severity_for(&self, script: &str) -> Severity {
        if script != "PKGBUILD" {
            self.severity_in_install_hook.unwrap_or(self.severity)
        } else {
            self.severity
        }
    }

    /// Renders the message, substituting any placeholders present.
    fn render(&self, script: &str, cmd: &str, func: &str, arg: &str, decoded: &str) -> String {
        let mut m = self.message.clone();
        if m.contains("{script}") {
            m = m.replace("{script}", script);
        }
        if m.contains("{cmd}") {
            m = m.replace("{cmd}", cmd);
        }
        if m.contains("{func}") {
            m = m.replace("{func}", func);
        }
        if m.contains("{arg}") {
            m = m.replace("{arg}", arg);
        }
        if m.contains("{decoded}") {
            m = m.replace("{decoded}", decoded);
        }
        // For non-PKGBUILD scripts, note the origin when the message did not
        // already reference it explicitly.
        if script != "PKGBUILD" && !self.message.contains("{script}") {
            m = format!("{m} (in {script})");
        }
        m
    }
}

impl Rule for CompiledRule {
    fn id(&self) -> &str {
        &self.id
    }
    fn description(&self) -> &str {
        &self.description
    }
    fn check(&self, ctx: &ScanContext) -> Vec<Finding> {
        let mut out = Vec::new();
        for m in &self.matchers {
            match m {
                CompiledMatch::Text { .. } => self.check_text(m, ctx, &mut out),
                CompiledMatch::Command { .. } => self.check_command(m, ctx, &mut out),
                CompiledMatch::Source { .. } => self.check_source(m, ctx, &mut out),
                CompiledMatch::Checksum { .. } => self.check_checksum(m, ctx, &mut out),
                CompiledMatch::InstallHook { .. } => self.check_install_hook(m, ctx, &mut out),
                CompiledMatch::Obfuscation { .. } => self.check_obfuscation(m, ctx, &mut out),
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Matcher evaluation
// ---------------------------------------------------------------------------

impl CompiledRule {
    fn check_text(&self, m: &CompiledMatch, ctx: &ScanContext, out: &mut Vec<Finding>) {
        let CompiledMatch::Text {
            scope,
            re,
            exclude,
            requires,
            deobfuscate,
            strip_comments,
            once_per_script,
        } = m
        else {
            return;
        };

        if *scope == Scope::PackageFn {
            for f in ctx.model.functions.iter().filter(|f| f.name == "package") {
                let mut hit = false;
                for (idx, line) in f.body_text.lines().enumerate() {
                    if hit && *once_per_script {
                        break;
                    }
                    let code = if *strip_comments { strip_comment(line) } else { line };
                    if re.is_match(code) && !exclude.iter().any(|e| e.is_match(code)) {
                        out.push(self.text_finding(line, f.line + idx, "PKGBUILD"));
                        hit = true;
                    }
                }
            }
            return;
        }

        // Build the list of scripts to scan for this scope, plus a de-obfuscated
        // pass when requested (so payloads hidden behind ANSI-C escapes /
        // quote-splitting are still matched). The de-obfuscated copies keep the
        // original line numbers.
        let deob = if *deobfuscate {
            deobfuscated_scripts(ctx)
        } else {
            Vec::new()
        };
        let mut scripts: Vec<(&str, &str)> = Vec::new();
        match scope {
            Scope::All => scripts.extend(ctx.all_scripts()),
            Scope::Pkgbuild => scripts.push(("PKGBUILD", ctx.raw)),
            Scope::InstallHook => {
                scripts.extend(ctx.extra_scripts.iter().map(|(n, c)| (n.as_str(), c.as_str())));
            }
            Scope::PackageFn => unreachable!(),
        }
        for (n, c) in &deob {
            let keep = match scope {
                Scope::All => true,
                Scope::Pkgbuild => n == "PKGBUILD",
                Scope::InstallHook => n != "PKGBUILD",
                Scope::PackageFn => false,
            };
            if keep {
                scripts.push((n.as_str(), c.as_str()));
            }
        }

        for (script, content) in scripts {
            if !requires.iter().all(|r| r.is_match(content)) {
                continue;
            }
            for (idx, line) in content.lines().enumerate() {
                let code = if *strip_comments { strip_comment(line) } else { line };
                if re.is_match(code) && !exclude.iter().any(|e| e.is_match(code)) {
                    out.push(self.text_finding(line, idx + 1, script));
                    if *once_per_script {
                        break;
                    }
                }
            }
        }
    }

    fn text_finding(&self, line: &str, lineno: usize, script: &str) -> Finding {
        Finding::new(
            self.id.clone(),
            self.severity_for(script),
            self.render(script, "", "", "", ""),
        )
        .at_line(lineno)
        .with_snippet(line)
    }

    fn check_command(&self, m: &CompiledMatch, ctx: &ScanContext, out: &mut Vec<Finding>) {
        let CompiledMatch::Command {
            names,
            scope,
            arg_pattern,
            arg_exclude,
            args_any_of,
        } = m
        else {
            return;
        };
        for (func, cmd) in ctx.model.all_commands() {
            let in_scope = match scope.as_str() {
                "any" => true,
                "toplevel" => func.is_none(),
                name => func == Some(name),
            };
            if !in_scope || !names.iter().any(|n| n == &cmd.name) {
                continue;
            }
            if let Some(re) = arg_pattern {
                let ok = cmd.args.iter().any(|a| {
                    re.is_match(a) && !arg_exclude.as_ref().is_some_and(|ex| ex.is_match(a))
                });
                if !ok {
                    continue;
                }
            }
            if !args_any_of.is_empty() && !cmd.args.iter().any(|a| args_any_of.contains(a)) {
                continue;
            }
            let where_ = func.unwrap_or("(top-level)");
            out.push(
                Finding::new(
                    self.id.clone(),
                    self.severity,
                    self.render("PKGBUILD", &cmd.name, where_, "", ""),
                )
                .at_line(cmd.line)
                .with_snippet(&cmd.text),
            );
        }
    }

    fn check_source(&self, m: &CompiledMatch, ctx: &ScanContext, out: &mut Vec<Finding>) {
        let CompiledMatch::Source {
            url_pattern,
            vcs_unpinned,
        } = m
        else {
            return;
        };
        let vars = scalar_vars(ctx);
        for a in source_assignments(ctx) {
            for value in &a.values {
                let expanded = expand(value, &vars);
                let url = strip_rename(&expanded);
                let mut hit = false;
                if let Some(re) = url_pattern
                    && re.is_match(url)
                {
                    hit = true;
                }
                if *vcs_unpinned
                    && is_vcs(url)
                    && !(url.contains("#commit=") || url.contains("#tag="))
                {
                    hit = true;
                }
                if hit {
                    out.push(
                        Finding::new(
                            self.id.clone(),
                            self.severity,
                            self.render("PKGBUILD", "", "", value, ""),
                        )
                        .at_line(a.line)
                        .with_snippet(value),
                    );
                }
            }
        }
    }

    fn check_checksum(&self, m: &CompiledMatch, ctx: &ScanContext, out: &mut Vec<Finding>) {
        let CompiledMatch::Checksum {
            requires_downloaded_source,
        } = m
        else {
            return;
        };
        if *requires_downloaded_source {
            let vars = scalar_vars(ctx);
            let has_download = source_assignments(ctx)
                .flat_map(|a| a.values.iter())
                .any(|v| is_downloaded_source(v, &vars));
            if !has_download {
                return;
            }
        }
        for a in &ctx.model.assignments {
            if a.name.ends_with("sums")
                && a.values.iter().any(|v| v.eq_ignore_ascii_case("SKIP"))
            {
                out.push(
                    Finding::new(
                        self.id.clone(),
                        self.severity,
                        self.render("PKGBUILD", "", "", &a.name, ""),
                    )
                    .at_line(a.line),
                );
            }
        }
    }

    fn check_install_hook(&self, m: &CompiledMatch, ctx: &ScanContext, out: &mut Vec<Finding>) {
        let CompiledMatch::InstallHook { contains_any } = m else {
            return;
        };
        for (name, content) in &ctx.extra_scripts {
            if contains_any.iter().any(|h| content.contains(h)) {
                out.push(Finding::new(
                    self.id.clone(),
                    self.severity_in_install_hook.unwrap_or(self.severity),
                    self.render(name, "", "", "", ""),
                ));
            }
        }
    }

    fn check_obfuscation(&self, m: &CompiledMatch, ctx: &ScanContext, out: &mut Vec<Finding>) {
        let CompiledMatch::Obfuscation { scope } = m else {
            return;
        };
        let mut scripts: Vec<(&str, &str)> = Vec::new();
        match scope {
            Scope::All => scripts.extend(ctx.all_scripts()),
            Scope::Pkgbuild => scripts.push(("PKGBUILD", ctx.raw)),
            Scope::InstallHook => {
                scripts.extend(ctx.extra_scripts.iter().map(|(n, c)| (n.as_str(), c.as_str())));
            }
            Scope::PackageFn => {
                for f in ctx.model.functions.iter().filter(|f| f.name == "package") {
                    scripts.push(("PKGBUILD", &f.body_text));
                }
            }
        }
        for (script, content) in scripts {
            for (idx, line) in content.lines().enumerate() {
                let code = strip_comment(line);
                if !looks_obfuscated(code) {
                    continue;
                }
                let decoded = shorten(&deobfuscate_line(code));
                out.push(
                    Finding::new(
                        self.id.clone(),
                        self.severity_for(script),
                        self.render(script, "", "", "", &decoded),
                    )
                    .at_line(idx + 1)
                    .with_snippet(line),
                );
            }
        }
    }
}

/// Truncates the decoded reconstruction for display, mirroring the snippet cap.
fn shorten(s: &str) -> String {
    let s = s.trim();
    if s.chars().count() > 200 {
        let cut: String = s.chars().take(200).collect();
        format!("{cut}…")
    } else {
        s.to_string()
    }
}

// ---------------------------------------------------------------------------
// Compilation
// ---------------------------------------------------------------------------

/// Compiles all rules in a TOML document. A malformed pattern, severity, scope,
/// or matcher is a hard error (a silently dropped security rule would be
/// dangerous).
pub fn compile(toml_src: &str, label: &str) -> Result<Vec<CompiledRule>> {
    let file: RuleFile =
        toml::from_str(toml_src).with_context(|| format!("failed to parse rules from {label}"))?;
    let mut rules = Vec::new();
    for spec in file.rule {
        let rule = compile_rule(spec, label)?;
        rules.push(rule);
    }
    Ok(rules)
}

fn compile_rule(spec: RuleSpec, label: &str) -> Result<CompiledRule> {
    let err = |e: regex::Error| {
        anyhow::anyhow!("invalid regex in rule `{}` ({label}): {e}", spec.id)
    };
    let re = |p: &str| Regex::new(p).map_err(err);

    // Resolve the matcher specs: explicit blocks, or a synthesized legacy text
    // matcher from a top-level `pattern`. Legacy rules did not de-obfuscate, so
    // that behavior is preserved.
    let specs: Vec<MatchSpec> = if !spec.matchers.is_empty() {
        spec.matchers
    } else if let Some(pattern) = spec.pattern.clone() {
        vec![MatchSpec {
            kind: "text".to_string(),
            scope: spec.scope.clone(),
            pattern: Some(pattern),
            deobfuscate: Some(false),
            ..Default::default()
        }]
    } else {
        bail!(
            "rule `{}` ({label}) has neither a `pattern` nor any [[rule.match]] block",
            spec.id
        );
    };

    let mut matchers = Vec::with_capacity(specs.len());
    for ms in specs {
        matchers.push(compile_match(ms, &spec.id, label, &re)?);
    }

    Ok(CompiledRule {
        id: spec.id,
        description: spec.description.unwrap_or_else(|| spec.message.clone()),
        severity: spec.severity,
        severity_in_install_hook: spec.severity_in_install_hook,
        message: spec.message,
        matchers,
    })
}

fn compile_match(
    ms: MatchSpec,
    id: &str,
    label: &str,
    re: &impl Fn(&str) -> Result<Regex>,
) -> Result<CompiledMatch> {
    let line_scope = |default: Scope| -> Result<Scope> {
        match &ms.scope {
            Some(s) => parse_scope(s),
            None => Ok(default),
        }
    };
    Ok(match ms.kind.as_str() {
        "text" => {
            let pattern = ms
                .pattern
                .as_deref()
                .with_context(|| format!("text matcher in rule `{id}` ({label}) needs `pattern`"))?;
            CompiledMatch::Text {
                scope: line_scope(Scope::All)?,
                re: re(pattern)?,
                exclude: ms.exclude.iter().map(|p| re(p)).collect::<Result<_>>()?,
                requires: ms.requires.iter().map(|p| re(p)).collect::<Result<_>>()?,
                deobfuscate: ms.deobfuscate.unwrap_or(true),
                strip_comments: ms.strip_comments.unwrap_or(true),
                once_per_script: ms.once_per_script,
            }
        }
        "command" => {
            if ms.names.is_empty() {
                bail!("command matcher in rule `{id}` ({label}) needs `names`");
            }
            CompiledMatch::Command {
                names: ms.names,
                scope: ms.scope.unwrap_or_else(|| "any".to_string()),
                arg_pattern: ms.arg_pattern.as_deref().map(re).transpose()?,
                arg_exclude: ms.arg_exclude.as_deref().map(re).transpose()?,
                args_any_of: ms.args_any_of,
            }
        }
        "source" => {
            if ms.url_pattern.is_none() && !ms.vcs_unpinned {
                bail!("source matcher in rule `{id}` ({label}) needs `url_pattern` or `vcs_unpinned`");
            }
            CompiledMatch::Source {
                url_pattern: ms.url_pattern.as_deref().map(re).transpose()?,
                vcs_unpinned: ms.vcs_unpinned,
            }
        }
        "checksum" => CompiledMatch::Checksum {
            requires_downloaded_source: ms.requires_downloaded_source.unwrap_or(true),
        },
        "install-hook" => {
            if ms.contains_any.is_empty() {
                bail!("install-hook matcher in rule `{id}` ({label}) needs `contains_any`");
            }
            CompiledMatch::InstallHook {
                contains_any: ms.contains_any,
            }
        }
        "obfuscation" => CompiledMatch::Obfuscation {
            scope: line_scope(Scope::All)?,
        },
        other => bail!("unknown matcher kind `{other}` in rule `{id}` ({label})"),
    })
}

/// Loads and compiles every rule from the given paths (files or directories).
pub fn load_from_paths(paths: &[PathBuf]) -> Result<Vec<Box<dyn Rule>>> {
    let mut out: Vec<Box<dyn Rule>> = Vec::new();
    for path in paths {
        for file in toml_files(path)? {
            let src = std::fs::read_to_string(&file)
                .with_context(|| format!("failed to read rules file {}", file.display()))?;
            for rule in compile(&src, &file.display().to_string())? {
                out.push(Box::new(rule));
            }
        }
    }
    Ok(out)
}

/// Resolves a path into the rule files to read: a directory yields its sorted
/// `*.toml` entries, a file is taken as-is.
fn toml_files(path: &Path) -> Result<Vec<PathBuf>> {
    if path.is_dir() {
        let mut files: Vec<PathBuf> = std::fs::read_dir(path)
            .with_context(|| format!("failed to read rules dir {}", path.display()))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("toml"))
            .collect();
        files.sort();
        Ok(files)
    } else if path.is_file() {
        Ok(vec![path.to_path_buf()])
    } else {
        bail!("rules path not found: {}", path.display());
    }
}

/// The default rules directory (`$XDG_CONFIG_HOME/aura/rules.d`, else
/// `$HOME/.config/aura/rules.d`), if it exists.
pub fn default_rule_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    let dir = base.join("aura").join("rules.d");
    dir.is_dir().then_some(dir)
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
    fn compiles_and_matches_custom_rule() {
        let toml = r#"
[[rule]]
id = "custom/telemetry"
severity = "high"
scope = "all"
pattern = 'telemetry\.example\.com'
message = "Contacts a known telemetry endpoint"
"#;
        let rules = compile(toml, "t").unwrap();
        assert_eq!(rules.len(), 1);
        let ctx = ctx_for("build(){ curl https://telemetry.example.com/x; }\n");
        let f = rules[0].check(&ctx);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "custom/telemetry");
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn comment_does_not_match_custom_rule() {
        let toml = "[[rule]]\nid=\"c/x\"\nseverity=\"low\"\npattern='evilword'\nmessage=\"m\"\n";
        let rules = compile(toml, "t").unwrap();
        let ctx = ctx_for("build(){ make; } # evilword here\n");
        assert!(rules[0].check(&ctx).is_empty());
    }

    #[test]
    fn invalid_regex_is_an_error() {
        let toml = "[[rule]]\nid=\"c/x\"\nseverity=\"low\"\npattern='('\nmessage=\"m\"\n";
        assert!(compile(toml, "t").is_err());
    }

    #[test]
    fn pkgbuild_scope_ignores_install_hook() {
        let toml = "[[rule]]\nid=\"c/x\"\nseverity=\"low\"\nscope=\"pkgbuild\"\npattern='needle'\nmessage=\"m\"\n";
        let rules = compile(toml, "t").unwrap();
        let mut ctx = ctx_for("pkgname=x\n");
        ctx.extra_scripts = vec![("x.install".into(), "post_install(){ needle; }\n".into())];
        assert!(rules[0].check(&ctx).is_empty());
    }

    #[test]
    fn command_matcher_matches_by_name_and_scope() {
        let toml = r#"
[[rule]]
id = "custom/no-sudo"
severity = "high"
message = "sudo used"
[[rule.match]]
kind = "command"
names = ["sudo", "su"]
scope = "any"
"#;
        let rules = compile(toml, "t").unwrap();
        let ctx = ctx_for("build(){ sudo make install; }\n");
        let f = rules[0].check(&ctx);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn source_matcher_flags_unpinned_vcs() {
        let toml = r#"
[[rule]]
id = "custom/vcs"
severity = "low"
message = "unpinned"
[[rule.match]]
kind = "source"
vcs_unpinned = true
"#;
        let rules = compile(toml, "t").unwrap();
        let ctx = ctx_for("source=(\"git+https://example.com/x.git\")\n");
        assert_eq!(rules[0].check(&ctx).len(), 1);
    }

    #[test]
    fn install_hook_severity_escalates() {
        let toml = r#"
[[rule]]
id = "custom/hook"
severity = "high"
severity_in_install_hook = "critical"
message = "pkg install"
[[rule.match]]
kind = "text"
pattern = 'npm install'
"#;
        let rules = compile(toml, "t").unwrap();
        let mut ctx = ctx_for("pkgname=x\n");
        ctx.extra_scripts = vec![("x.install".into(), "post_install(){ npm install; }\n".into())];
        let f = rules[0].check(&ctx);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Critical);
    }

    #[test]
    fn unknown_matcher_kind_is_an_error() {
        let toml = "[[rule]]\nid=\"c/x\"\nseverity=\"low\"\nmessage=\"m\"\n[[rule.match]]\nkind=\"bogus\"\n";
        assert!(compile(toml, "t").is_err());
    }
}
