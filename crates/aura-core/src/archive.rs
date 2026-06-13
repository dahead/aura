//! Scanning of package archives.
//!
//! Accepts compressed tarballs — `.tar.gz`/`.tgz`, `.tar.zst` (incl. built
//! `.pkg.tar.zst`), and `.tar.xz` — extracts the `PKGBUILD` and any install
//! scripts (`*.install` / `.INSTALL`), and scans them together. This is what
//! catches the real-world attack pattern where the payload lives in the
//! `.install` file shipped alongside the PKGBUILD.
//!
//! Archives are untrusted input, so extraction is bounded: only the small files
//! we care about are read, with per-file, total-decompressed, and entry-count
//! caps to defend against decompression bombs. Nothing is ever written to disk
//! or executed.

use std::io::Read;

use anyhow::{bail, Context, Result};

use crate::Report;
use crate::input::LoadedPkgbuild;

/// Maximum bytes read from a single script entry.
const PER_FILE_MAX: u64 = 1024 * 1024;
/// Maximum total decompressed bytes processed (decompression-bomb guard).
const TOTAL_DECOMP_MAX: u64 = 32 * 1024 * 1024;
/// Maximum number of archive entries inspected.
const MAX_ENTRIES: usize = 4096;

enum Compression {
    Gzip,
    Zstd,
    Xz,
}

fn detect(bytes: &[u8]) -> Result<Compression> {
    if bytes.starts_with(&[0x1f, 0x8b]) {
        Ok(Compression::Gzip)
    } else if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Ok(Compression::Zstd)
    } else if bytes.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        Ok(Compression::Xz)
    } else {
        bail!("unrecognized archive format (expected a gzip, zstd, or xz tarball)")
    }
}

fn is_install_script(name: &str) -> bool {
    name.ends_with(".install") || name == ".INSTALL"
}

/// Extracts the PKGBUILD and install scripts from a compressed tarball.
pub fn load_archive(source_name: impl Into<String>, bytes: &[u8]) -> Result<LoadedPkgbuild> {
    let decoder: Box<dyn Read> = match detect(bytes)? {
        Compression::Gzip => Box::new(flate2::read::GzDecoder::new(bytes)),
        Compression::Zstd => {
            Box::new(zstd::stream::read::Decoder::new(bytes).context("zstd decoder")?)
        }
        Compression::Xz => Box::new(xz2::read::XzDecoder::new(bytes)),
    };

    // Bound the total decompressed bytes we will ever read.
    let mut archive = tar::Archive::new(decoder.take(TOTAL_DECOMP_MAX));

    let mut content = String::new();
    let mut have_pkgbuild = false;
    let mut extra_scripts: Vec<(String, String)> = Vec::new();

    let entries = archive.entries().context("reading archive entries")?;
    for (i, entry) in entries.enumerate() {
        if i >= MAX_ENTRIES {
            break;
        }
        let mut entry = entry.context("reading archive entry")?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let name = match entry
            .path()
            .ok()
            .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_owned))
        {
            Some(n) => n,
            None => continue,
        };

        let is_pkgbuild = name == "PKGBUILD";
        if !(is_pkgbuild || is_install_script(&name)) {
            continue; // ignore sources and other files
        }
        if entry.size() > PER_FILE_MAX {
            continue; // skip implausibly large script entries
        }

        let mut raw = Vec::new();
        if entry.read_to_end(&mut raw).is_err() {
            continue;
        }
        let text = String::from_utf8_lossy(&raw).into_owned();

        if is_pkgbuild {
            if !have_pkgbuild {
                content = text;
                have_pkgbuild = true;
            }
        } else {
            extra_scripts.push((name, text));
        }
    }

    if !have_pkgbuild && extra_scripts.is_empty() {
        bail!("archive contains no PKGBUILD or install script");
    }

    Ok(LoadedPkgbuild {
        source_name: source_name.into(),
        content,
        extra_scripts,
    })
}

/// Convenience: extract an archive and run the full rule set over it.
pub fn scan_archive(source_name: impl Into<String>, bytes: &[u8]) -> Result<Report> {
    let loaded = load_archive(source_name, bytes)?;
    crate::scan(loaded.source_name, &loaded.content, loaded.extra_scripts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression as GzLevel;
    use flate2::write::GzEncoder;

    fn make_targz(files: &[(&str, &str)]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), GzLevel::default());
        {
            let mut builder = tar::Builder::new(&mut enc);
            for (name, content) in files {
                let data = content.as_bytes();
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, name, data).unwrap();
            }
            builder.finish().unwrap();
        }
        enc.finish().unwrap()
    }

    #[test]
    fn extracts_pkgbuild_and_install_from_targz() {
        let tar = make_targz(&[
            ("cpuset/PKGBUILD", "pkgname=cpuset\npackage(){ make; }\n"),
            (
                "cpuset/cpuset.install",
                "post_install() {\n  cd /tmp\n  bun add evil\n}\n",
            ),
        ]);
        let loaded = load_archive("cpuset.tar.gz", &tar).unwrap();
        assert!(loaded.content.contains("pkgname=cpuset"));
        assert_eq!(loaded.extra_scripts.len(), 1);
        assert!(loaded.extra_scripts[0].0.ends_with(".install"));
    }

    #[test]
    fn scan_archive_flags_install_payload() {
        let tar = make_targz(&[
            ("pkg/PKGBUILD", "pkgname=x\n"),
            ("pkg/x.install", "post_install() {\n  bun add evil\n}\n"),
        ]);
        let report = scan_archive("x.tar.gz", &tar).unwrap();
        assert!(report.findings.iter().any(|f| {
            f.rule_id == "supplychain/runtime-package-install"
                && f.severity == crate::Severity::Critical
        }));
    }

    #[test]
    fn skips_oversized_entry() {
        let big = "x".repeat((PER_FILE_MAX + 10) as usize);
        let tar = make_targz(&[("PKGBUILD", "pkgname=x\n"), ("huge.install", &big)]);
        let loaded = load_archive("t", &tar).unwrap();
        assert!(loaded.extra_scripts.is_empty(), "oversized entry must be skipped");
    }

    #[test]
    fn rejects_unknown_format() {
        assert!(load_archive("t", b"not an archive").is_err());
    }
}
