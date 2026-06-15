//! Parity test: proves the external rule engine covers the full logic of every
//! built-in rule.
//!
//! For each sample/fixture PKGBUILD it scans twice — once with the hardcoded
//! built-in rules, once with `samples/rules/builtins.toml` loaded through the
//! external engine — and asserts the two produce the same findings (compared by
//! `rule_id`, line, and severity). The human-readable message is intentionally
//! not compared: built-ins embed contextual prose, which is cosmetic.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use aura_core::analysis::rules::{all_rules, external};
use aura_core::input::local;
use aura_core::{Rule, ScanContext};

type Key = (String, usize, String);

fn keys(rules: &[Box<dyn Rule>], ctx: &ScanContext) -> BTreeSet<Key> {
    let mut set = BTreeSet::new();
    for r in rules {
        for f in r.check(ctx) {
            set.insert((
                f.rule_id.clone(),
                f.line.unwrap_or(0),
                format!("{:?}", f.severity),
            ));
        }
    }
    set
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("repo root")
        .to_path_buf()
}

/// Collects every PKGBUILD-bearing path under the sample and fixture trees.
fn targets() -> Vec<PathBuf> {
    let root = repo_root();
    let mut out = Vec::new();

    // samples/pkgbuild/<case>/PKGBUILD
    let samples = root.join("samples/pkgbuild");
    for entry in std::fs::read_dir(&samples).expect("read samples").flatten() {
        let p = entry.path();
        if p.is_dir() && p.join("PKGBUILD").is_file() {
            out.push(p);
        }
    }

    // crates/aura-cli/tests/fixtures: *.PKGBUILD files and dirs holding a PKGBUILD
    let fixtures = root.join("crates/aura-cli/tests/fixtures");
    for entry in std::fs::read_dir(&fixtures).expect("read fixtures").flatten() {
        let p = entry.path();
        let is_dir_pkg = p.is_dir() && p.join("PKGBUILD").is_file();
        let is_pkg_file =
            p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("PKGBUILD");
        if is_dir_pkg || is_pkg_file {
            out.push(p);
        }
    }

    out.sort();
    assert!(out.len() >= 10, "expected several targets, found {}", out.len());
    out
}

#[test]
fn external_engine_reproduces_builtins() {
    let builtins = all_rules();
    let external_rules =
        external::load_from_paths(&[repo_root().join("samples/rules/builtins.toml")])
            .expect("compile builtins.toml");

    let mut mismatches = Vec::new();
    for target in targets() {
        let loaded = local::load(&target).expect("load PKGBUILD");
        let model = aura_core::parser::parse(&loaded.content).expect("parse");
        let ctx = ScanContext {
            source_name: loaded.source_name.clone(),
            raw: &loaded.content,
            model,
            extra_scripts: loaded.extra_scripts.clone(),
        };

        let want = keys(&builtins, &ctx);
        let got = keys(&external_rules, &ctx);
        if want != got {
            let missing: Vec<_> = want.difference(&got).collect();
            let extra: Vec<_> = got.difference(&want).collect();
            mismatches.push(format!(
                "\n{}:\n  only in built-ins: {:?}\n  only in external: {:?}",
                target.display(),
                missing,
                extra
            ));
        }
    }

    assert!(
        mismatches.is_empty(),
        "external engine diverges from built-ins:{}",
        mismatches.join("")
    );
}
