//! End-to-end tests: invoke the built binary on fixture PKGBUILDs and check the
//! expected findings and exit codes.

use std::io::Write;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_aura");

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// Runs the binary with the given arguments; returns (stdout, exit code).
fn run(args: &[&str]) -> (String, i32) {
    let out = Command::new(BIN)
        .args(args)
        .output()
        .expect("failed to run the binary");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        out.status.code().expect("process without exit code"),
    )
}

#[test]
fn clean_pkgbuild_has_no_findings() {
    let (stdout, code) = run(&["--format", "json", &fixture("clean.PKGBUILD")]);
    assert!(stdout.contains("\"findings\": []"), "stdout:\n{stdout}");
    assert_eq!(code, 0);
}

#[test]
fn rce_pkgbuild_flags_remote_code_execution() {
    let (stdout, code) = run(&["--format", "json", &fixture("malicious_rce.PKGBUILD")]);
    for expected in [
        "rce/pipe-to-shell",
        "rce/decode-to-shell",
        "rce/reverse-shell",
        "rce/eval",
    ] {
        assert!(stdout.contains(expected), "missing: {expected}\n{stdout}");
    }
    assert_eq!(code, 2, "critical findings must yield exit code 2");
}

#[test]
fn privilege_pkgbuild_flags_system_tampering() {
    let (stdout, code) = run(&["--format", "json", &fixture("malicious_privilege.PKGBUILD")]);
    for expected in [
        "privilege/sudo-in-build",
        "privilege/write-outside-destdir",
        "privilege/setuid",
        "privilege/sensitive-target",
    ] {
        assert!(stdout.contains(expected), "missing: {expected}\n{stdout}");
    }
    assert_eq!(code, 2);
}

#[test]
fn exfil_pkgbuild_flags_data_exfiltration() {
    let (stdout, code) = run(&["--format", "json", &fixture("malicious_exfil.PKGBUILD")]);
    assert!(stdout.contains("exfil/env-to-remote"), "{stdout}");
    assert!(stdout.contains("net/network-in-package"), "{stdout}");
    assert_eq!(code, 2);
}

#[test]
fn insecure_source_pkgbuild_flags_integrity_issues() {
    let (stdout, code) = run(&["--format", "json", &fixture("insecure_source.PKGBUILD")]);
    for expected in [
        "integrity/insecure-source-url",
        "integrity/skip-checksum",
        "integrity/unpinned-vcs",
    ] {
        assert!(stdout.contains(expected), "missing: {expected}\n{stdout}");
    }
    assert_eq!(code, 1, "medium-only findings must yield exit code 1");
}

#[test]
fn supplychain_runtime_install_in_install_hook_is_critical() {
    // Reproduces the AUR malware incident: an .install hook calls `bun add`.
    let (stdout, code) = run(&["--format", "json", &fixture("cpuset")]);
    assert!(
        stdout.contains("supplychain/runtime-package-install"),
        "{stdout}"
    );
    assert!(stdout.contains("\"severity\": \"critical\""), "{stdout}");
    assert_eq!(code, 2);
}

#[test]
fn targz_archive_is_scanned_including_install() {
    // The archive bundles PKGBUILD + cpuset-deps.install (with `bun add`).
    let (stdout, code) = run(&["--format", "json", &fixture("cpuset.tar.gz")]);
    assert!(
        stdout.contains("supplychain/runtime-package-install"),
        "{stdout}"
    );
    assert!(stdout.contains("\"severity\": \"critical\""), "{stdout}");
    assert_eq!(code, 2);
}

#[test]
fn obfuscated_install_hook_is_deobfuscated_and_flagged() {
    // The .install hides `bun add …` behind ANSI-C escapes and quote-splitting.
    // aura must flag the obfuscation itself and still see through to the payload.
    let (stdout, code) = run(&["--format", "json", &fixture("obfuscated")]);
    assert!(stdout.contains("evasion/obfuscated-shell"), "{stdout}");
    assert!(
        stdout.contains("supplychain/runtime-package-install"),
        "{stdout}"
    );
    assert!(
        stdout.contains("bun add ansi-colors nextfile-js"),
        "decoded payload should be reported\n{stdout}"
    );
    assert_eq!(code, 2);
}

#[test]
fn sample_corpus_matches_expected_verdicts() {
    // Optional corpus under <repo>/samples/zst; skip gracefully if absent.
    let dir = format!("{}/../../samples/zst", env!("CARGO_MANIFEST_DIR"));
    if !std::path::Path::new(&dir).is_dir() {
        return;
    }
    let bad = [
        "alvr-streamer.tar.gz",
        "keepassx2.tar.xz",
        "premake-git.tar.zst",
        "harmless-looking-tool.tar.xz",
    ];
    let good = ["joplin-desktop.tar.gz", "hello.tar.zst"];

    for f in bad {
        let p = format!("{dir}/{f}");
        if !std::path::Path::new(&p).exists() {
            continue;
        }
        let (_, code) = run(&["--format", "json", &p]);
        assert_eq!(code, 2, "{f} should be flagged dangerous (exit 2)");
    }
    for f in good {
        let p = format!("{dir}/{f}");
        if !std::path::Path::new(&p).exists() {
            continue;
        }
        let (_, code) = run(&["--format", "json", &p]);
        assert_eq!(code, 0, "{f} must be clean (exit 0)");
    }
}

#[test]
fn stdin_input_matches_file_input() {
    let content = std::fs::read_to_string(fixture("malicious_rce.PKGBUILD")).unwrap();

    let mut child = Command::new(BIN)
        .args(["--format", "json", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(content.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(stdout.contains("rce/pipe-to-shell"), "{stdout}");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn min_severity_filters_lower_findings() {
    // insecure_source only contains Medium/Low; with the "high" filter nothing remains.
    let (stdout, _) = run(&[
        "--format",
        "json",
        "--min-severity",
        "high",
        &fixture("insecure_source.PKGBUILD"),
    ]);
    assert!(stdout.contains("\"findings\": []"), "{stdout}");
}

#[test]
fn fail_on_overrides_exit_policy() {
    // insecure_source has Medium/Low only (default exit 1).
    let f = fixture("insecure_source.PKGBUILD");
    let (_, code) = run(&["--format", "json", "--fail-on", "high", &f]);
    assert_eq!(code, 0, "no high+ finding -> exit 0");
    let (_, code) = run(&["--format", "json", "--fail-on", "medium", &f]);
    assert_eq!(code, 2, "medium finding reaches threshold -> exit 2");
}

#[test]
fn external_rules_are_loaded_and_applied() {
    let dir = std::env::temp_dir().join(format!("aura-rules-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("custom.toml");
    std::fs::write(
        &rules,
        "[[rule]]\nid=\"custom/telemetry\"\nseverity=\"high\"\nscope=\"all\"\npattern='telemetry\\.example\\.com'\nmessage=\"telemetry endpoint\"\n",
    )
    .unwrap();

    let pkgbuild = format!("{}/extra-rule.PKGBUILD", dir.display());
    std::fs::write(
        &pkgbuild,
        "pkgname=x\nbuild(){ curl https://telemetry.example.com/x; }\n",
    )
    .unwrap();

    let (stdout, code) = run(&[
        "--format",
        "json",
        "--rules",
        rules.to_str().unwrap(),
        &pkgbuild,
    ]);
    assert!(stdout.contains("custom/telemetry"), "{stdout}");
    assert_eq!(code, 2, "high finding -> exit 2");

    let (list, _) = run(&["--list-rules", "--rules", rules.to_str().unwrap()]);
    assert!(list.contains("custom/telemetry"));
    assert!(list.contains("[custom]"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn list_rules_prints_catalog() {
    let (stdout, code) = run(&["--list-rules"]);
    assert!(stdout.contains("rce/pipe-to-shell"));
    assert!(stdout.contains("privilege/setuid"));
    assert_eq!(code, 0);
}
