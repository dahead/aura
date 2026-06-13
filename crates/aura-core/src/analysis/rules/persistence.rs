//! Persistence rules.

use std::sync::LazyLock;

use regex::Regex;

use super::super::rule::Finding;
use super::super::severity::Severity;
use super::super::ScanContext;

/// A systemd *system* unit path (where auto-starting units live).
static SYSTEMD_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"systemd/system").expect("valid regex"));

/// An auto-restart directive of a systemd service unit.
static RESTART: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)Restart\s*=\s*(always|on-failure|on-abnormal|on-watchdog)").expect("valid regex")
});

/// Flags a script that both writes to a systemd system path **and** contains an
/// auto-restart directive — i.e. an auto-starting unit is generated inline in
/// the PKGBUILD or `.install` hook. Legitimate packages ship the `.service` as a
/// source file, so the build text itself rarely contains `Restart=`; doing so
/// inline is a classic persistence indicator.
pub fn systemd_unit(ctx: &ScanContext) -> Vec<Finding> {
    let mut out = Vec::new();
    for (script, content) in ctx.all_scripts() {
        if !SYSTEMD_PATH.is_match(content) {
            continue;
        }
        if let Some((idx, line)) = content.lines().enumerate().find(|(_, l)| RESTART.is_match(l)) {
            let where_ = if script == "PKGBUILD" {
                String::new()
            } else {
                format!(" (in {script})")
            };
            out.push(
                Finding::new(
                    "persistence/systemd-unit",
                    Severity::High,
                    format!(
                        "An auto-restart systemd unit is written to a systemd path{where_} — possible persistence mechanism"
                    ),
                )
                .at_line(idx + 1)
                .with_snippet(line),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ScanContext;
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
    fn flags_inline_restart_unit() {
        let src = "package() {\n  install -d \"$pkgdir/etc/systemd/system\"\n  cat > \"$pkgdir/etc/systemd/system/x.service\" <<EOF\n[Service]\nExecStart=/usr/bin/x\nRestart=always\nEOF\n}\n";
        let ctx = ctx_for(src);
        let f = systemd_unit(&ctx);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "persistence/systemd-unit");
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn quiet_for_plain_package() {
        let src = "pkgname=x\npackage() {\n  make DESTDIR=\"$pkgdir\" install\n}\n";
        assert!(systemd_unit(&ctx_for(src)).is_empty());
    }

    #[test]
    fn quiet_when_only_systemd_path_no_restart() {
        // Installing a (sourced) unit without an inline Restart= must not fire.
        let src = "package() {\n  install -Dm644 x.service \"$pkgdir/usr/lib/systemd/system/x.service\"\n}\n";
        assert!(systemd_unit(&ctx_for(src)).is_empty());
    }
}
