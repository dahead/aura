//! End-to-End-Tests: rufen das gebaute Binary auf Fixture-PKGBUILDs auf und
//! prüfen erwartete Funde sowie Exit-Codes.

use std::io::Write;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_aura");

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// Führt das Binary mit den gegebenen Argumenten aus; liefert (stdout, exit-code).
fn run(args: &[&str]) -> (String, i32) {
    let out = Command::new(BIN)
        .args(args)
        .output()
        .expect("Binary konnte nicht ausgeführt werden");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        out.status.code().expect("Prozess ohne Exit-Code"),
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
        assert!(stdout.contains(expected), "fehlt: {expected}\n{stdout}");
    }
    assert_eq!(code, 2, "kritische Funde müssen Exit-Code 2 ergeben");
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
        assert!(stdout.contains(expected), "fehlt: {expected}\n{stdout}");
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
        assert!(stdout.contains(expected), "fehlt: {expected}\n{stdout}");
    }
    assert_eq!(code, 1, "nur Medium-Funde müssen Exit-Code 1 ergeben");
}

#[test]
fn supplychain_runtime_install_in_install_hook_is_critical() {
    // Reproduziert den AUR-Malware-Vorfall: ein .install-Hook ruft `bun add` auf.
    let (stdout, code) = run(&["--format", "json", &fixture("cpuset")]);
    assert!(
        stdout.contains("supplychain/runtime-package-install"),
        "{stdout}"
    );
    assert!(stdout.contains("\"severity\": \"critical\""), "{stdout}");
    assert_eq!(code, 2);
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
    // insecure_source enthält nur Medium/Low; mit Filter "high" bleibt nichts übrig.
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
fn list_rules_prints_catalog() {
    let (stdout, code) = run(&["--list-rules"]);
    assert!(stdout.contains("rce/pipe-to-shell"));
    assert!(stdout.contains("privilege/setuid"));
    assert_eq!(code, 0);
}
