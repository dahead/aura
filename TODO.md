# aura — TODO / Backlog

Working backlog. Each item has a unique codename.

---

## Done

All items below are implemented, tested, and on `main`. Bug fixes were written
test-first (failing test proving the bug, then the root-cause fix).

| Codename | Type | What it does | Commit |
|---|---|---|---|
| `Hush` | bugfix | Bash comments no longer trigger regex-based findings (`strip_comment`) | `4b2d419` |
| `Sentinel` | feature | `# aura: ignore` / `# aura: ignore[rule-id]` inline finding suppression | `1bdc9a0` |
| `Gatekeeper` | feature | `--fail-on <severity>` configurable exit-code threshold | `d758b38` |
| `CleanExpand` | bugfix | Token-aware `$name`/`${name}` expansion in integrity rules | `b49c29a` |
| `SplitAware` | bugfix | Resolve `$pkgbase` / custom vars in `install=` detection | `3b29359` |
| `QuietBanner` | fix | Skip the startup banner for `--list-rules` | `645c15a` |
| `SubstGuard` | bugfix | `net/network-in-package` only flags network VCS subcommands | `389e41d` |
| `RuleForge` | feature | External user-defined rules from TOML (`--rules`, `$AURA_RULES`, `rules.d/`) | `6fb8082` |
| `Unmask` | feature | Detect obfuscated shell code (ANSI-C escapes, quote-splitting) and de-obfuscate so existing rules see the payload (`evasion/obfuscated-shell`) | `cfb069d` |
| `ParityForge` | feature | External rule DSL reaches full parity with the built-ins — `text`/`command`/`source`/`checksum`/`install-hook`/`obfuscation` matchers sharing the same engine; all 17 built-ins reproduced in `samples/rules/builtins.toml`, guarded by a parity test | `cfb069d` |
| `Reflow` | bugfix | Findings panel no longer widens when an obfuscated snippet contains a long unbreakable line — grid tracks get `min-width: 0` so the snippet scrolls within its column | `21d5828` |

User-facing docs are in [README.md](README.md) (custom rules, suppression,
`--fail-on`); contributor notes in [DEVELOPMENT.md](DEVELOPMENT.md).

---

## Backlog (scheduled)

- `Prebuilt` — release scripts that produce static Linux binaries to publish on
  Codeberg (Releases / git), so users can run `aura` without installing Rust or
  Cargo and compiling from source. Target a portable build (e.g. musl static
  linking for `x86_64-unknown-linux-musl`), checksums, and a short install note
  in the README.

---

## Icebox (ideas, not scheduled)

- LLM-based semantic evaluation and external reputation data (maintainer/domain
  reputation). The `Rule` trait accommodates this later.
- Scan-by-URL beyond the host allowlist (vetted public-IP fetch with a
  private-range denylist) and in-app per-IP rate limiting.
