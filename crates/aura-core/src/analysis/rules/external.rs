//! External, user-defined rules loaded from TOML files.
//!
//! A rules file lists one or more `[[rule]]` tables. Each compiles to a
//! [`RegexRule`] that runs alongside the built-ins:
//!
//! ```toml
//! [[rule]]
//! id = "custom/telemetry-endpoint"
//! severity = "high"             # info | low | medium | high | critical
//! scope = "all"                 # all | pkgbuild | install-hook | package-fn
//! pattern = 'telemetry\.example\.com'
//! message = "Contacts a known telemetry endpoint"
//! description = "..."           # optional, shown by --list-rules
//! ```

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::Deserialize;

use super::super::ScanContext;
use super::super::rule::{Finding, Rule};
use super::super::severity::Severity;
use super::strip_comment;

#[derive(Deserialize)]
struct RuleFile {
    #[serde(default)]
    rule: Vec<RuleSpec>,
}

#[derive(Deserialize)]
struct RuleSpec {
    id: String,
    severity: Severity,
    #[serde(default)]
    scope: Scope,
    pattern: String,
    message: String,
    description: Option<String>,
}

/// Where a rule's pattern is applied.
#[derive(Deserialize, Clone, Copy, Default)]
#[serde(rename_all = "kebab-case")]
enum Scope {
    /// Every line of the PKGBUILD and all extra scripts.
    #[default]
    All,
    /// Only the PKGBUILD.
    Pkgbuild,
    /// Only extra scripts (`.install` hooks).
    InstallHook,
    /// Only the body of the `package()` function.
    PackageFn,
}

/// A compiled user-defined regex rule.
pub struct RegexRule {
    id: String,
    description: String,
    severity: Severity,
    scope: Scope,
    re: Regex,
    message: String,
}

impl RegexRule {
    fn scan_lines(&self, content: &str, script: &str, out: &mut Vec<Finding>) {
        for (idx, line) in content.lines().enumerate() {
            if self.re.is_match(strip_comment(line)) {
                out.push(self.make(line, idx + 1, script));
            }
        }
    }

    fn make(&self, line: &str, lineno: usize, script: &str) -> Finding {
        let msg = if script == "PKGBUILD" {
            self.message.clone()
        } else {
            format!("{} (in {script})", self.message)
        };
        Finding::new(self.id.clone(), self.severity, msg)
            .at_line(lineno)
            .with_snippet(line)
    }
}

impl Rule for RegexRule {
    fn id(&self) -> &str {
        &self.id
    }
    fn description(&self) -> &str {
        &self.description
    }
    fn check(&self, ctx: &ScanContext) -> Vec<Finding> {
        let mut out = Vec::new();
        match self.scope {
            Scope::All => {
                for (script, content) in ctx.all_scripts() {
                    self.scan_lines(content, script, &mut out);
                }
            }
            Scope::Pkgbuild => self.scan_lines(ctx.raw, "PKGBUILD", &mut out),
            Scope::InstallHook => {
                for (name, content) in &ctx.extra_scripts {
                    self.scan_lines(content, name, &mut out);
                }
            }
            Scope::PackageFn => {
                for f in ctx.model.functions.iter().filter(|f| f.name == "package") {
                    for (idx, line) in f.body_text.lines().enumerate() {
                        if self.re.is_match(strip_comment(line)) {
                            out.push(self.make(line, f.line + idx, "PKGBUILD"));
                        }
                    }
                }
            }
        }
        out
    }
}

/// Compiles all rules in a TOML document. A malformed pattern or severity is a
/// hard error (a silently dropped security rule would be dangerous).
pub fn compile(toml_src: &str, label: &str) -> Result<Vec<RegexRule>> {
    let file: RuleFile =
        toml::from_str(toml_src).with_context(|| format!("failed to parse rules from {label}"))?;
    let mut rules = Vec::new();
    for spec in file.rule {
        let re = Regex::new(&spec.pattern)
            .with_context(|| format!("invalid regex in rule `{}` ({label})", spec.id))?;
        let description = spec.description.unwrap_or_else(|| spec.message.clone());
        rules.push(RegexRule {
            id: spec.id,
            description,
            severity: spec.severity,
            scope: spec.scope,
            re,
            message: spec.message,
        });
    }
    Ok(rules)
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
}
