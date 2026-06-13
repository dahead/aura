# Development

Internal documentation for contributors. End users see [README.md](README.md).

## Workspace layout

The project is a Cargo workspace with three crates:

```
crates/
  aura-core/   library — the analysis engine, reused by both front-ends
    src/input/     sources: local (file/dir/archive), AUR download (ureq), stdin
    src/parser/    tree-sitter-bash → PkgModel (variables, functions, commands)
    src/analysis/  Rule trait + rule catalog + engine + severities
    src/archive.rs tar.gz/.zst/.xz extraction (PKGBUILD + install scripts), bounded
    src/diff/      AUR git comparison: added lines + change heuristics (similar)
    src/lib.rs     re-exports + `scan()` / `archive::scan_archive()` helpers
  aura-cli/    binary `aura` — CLI front-end (cli args, human/json report)
    tests/         integration tests + fixtures
  aura-web/    binary `aura-web` — axum HTTP server + web UI
    src/api.rs     routes/handlers + response envelope
    src/fetch.rs   SSRF-guarded URL fetch (allowlist, https-only)
    static/        embedded web UI (index.html, styles.css, app.js)
```

`aura-core` is the single source of truth. Front-ends call
`aura_core::scan(source_name, content, extra_scripts) -> Report` (or
`scan_with(..., extra_rules)` to add user-defined rules; the CLI additionally
uses `aura_core::diff::*` for `--diff`). Rules are implemented either AST-based
(precise) via the `PkgModel` or heuristically over the raw text.

## Adding a built-in rule

1. Add a function `fn my_rule(ctx: &ScanContext) -> Vec<Finding>` in the
   appropriate file under `crates/aura-core/src/analysis/rules/<category>.rs`.
2. Register it in `analysis/rules/mod.rs::all_rules()`.
3. AST-based rules use `ctx.model` (`PkgModel`); heuristic rules use
   `ctx.all_scripts()` via the `scan_regex` helper, which already strips Bash
   comments (`strip_comment`) so commented-out code does not raise findings.
4. **Important:** path-related rules must account for `refers_to_destdir()` so
   that legitimate packaging into `$pkgdir`/`$srcdir` is not reported as system
   tampering (the most common false-positive source).

A new rule is exposed by all front-ends automatically (CLI and web both run the
full catalog via `aura_core::analyze`).

## External (user-defined) rules

Regex-only rules can be supplied at runtime as TOML, without recompiling — see
the "Custom rules" section of the README for the format. They are compiled in
`analysis/rules/external.rs` into `RegexRule` (a data-driven `Rule`) and run
alongside the built-ins via `analyze_with` / `scan_with`. The CLI gathers them
in `load_rules()` from `--rules`, `$AURA_RULES`, and
`~/.config/aura/rules.d/`. `aura-web` intentionally runs built-ins only (no
server-side file access).

## Suppression

`# aura: ignore` / `# aura: ignore[rule-id, ...]` comments suppress findings on
their line. This is applied centrally in `analysis::analyze_with` (after all
rules run), so it covers built-in and external rules uniformly.

## Running the web server

```sh
cargo run -p aura-web                 # serves http://127.0.0.1:8080
cargo run -p aura-web -- --addr 0.0.0.0:9000
AURA_WEB_ADDR=127.0.0.1:9000 cargo run -p aura-web
```

Endpoints (all POST endpoints return the envelope
`{ "report": <Report>, "pkgbuild": "<analyzed text>" }` so the UI can render the
annotated source uniformly; the shared `Report` type and the CLI are unchanged):

- `GET /` and other paths → embedded UI assets (`rust-embed` + `mime_guess`;
  embedded in release builds, read from `static/` in debug builds).
- `POST /api/scan` — `{"pkgbuild": "…"}`
- `POST /api/scan/aur` — `{"name": "…"}`; fetches the AUR **snapshot tarball**
  (PKGBUILD + all install scripts), falling back to the plain PKGBUILD + single
  `install=` reference on failure.
- `POST /api/scan/url` — `{"url": "<https url>"}`; AUR package URLs are routed
  through the AUR fetch, otherwise the URL is fetched directly.
- `POST /api/scan/archive` — raw archive bytes (`application/octet-stream`);
  16 MiB body limit (route-local), extracted via `aura_core::archive`.

Hardening: blocking work (parsing, AUR/URL fetch, archive extraction) runs in
`spawn_blocking`; middleware enforces a 1 MiB body limit (16 MiB for archive
uploads), a per-request timeout, and a concurrency cap; archive extraction is
bounded (per-file/total-decompressed/entry-count caps in `src/archive.rs`); the
URL fetch (`src/fetch.rs`) is **https-only + host-allowlist** (override via
`AURA_WEB_URL_ALLOWLIST`), with redirects disabled and size/time caps to prevent
SSRF. Per-IP rate limiting and TLS are expected from a reverse proxy.
The web app deliberately does not expose `--diff` (cloning AUR git per request is
a resource/abuse vector to add later behind rate limiting).

## Tests

```sh
cargo test                 # whole workspace
cargo clippy --all-targets
```

- `aura-core`: unit tests for the parser, severities, diff logic
  (`added_lines`, `analyze_changes`), and archive extraction (in-memory tarball,
  oversized-entry cap) — offline.
- `aura-cli`: integration tests (`crates/aura-cli/tests/integration.rs`) run the
  binary against fixture PKGBUILDs in `tests/fixtures/` (one clean fixture plus
  one per attack category, `cpuset/` as a reproduction of the 2025 AUR incident,
  and `cpuset.tar.gz` for the archive path).
- `aura-web`: `fetch.rs` SSRF-policy unit tests (offline) and handler tests via
  axum `oneshot` (envelope shape, supplychain detection, URL rejection, asset
  serving).

## Out of scope (for now)

- LLM-based semantic evaluation and external reputation data (maintainer/domain
  reputation). The architecture (`Rule` trait, AUR RPC integration) accommodates
  both later.
- Scan-by-URL beyond the host allowlist (e.g. vetted public-IP fetching with a
  private-range denylist) and per-IP rate limiting inside the app.
