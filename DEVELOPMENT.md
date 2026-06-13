# Development

Internal documentation for contributors. End users see [README.md](README.md).

## Architecture

```
input/     sources: local, AUR download (ureq), stdin
parser/    tree-sitter-bash → PkgModel (variables, functions, commands)
analysis/  Rule trait + rule catalog + engine + severities
diff/      AUR git comparison: added lines + change heuristics (similar)
report/    human (colored) and json
```

Rules are implemented either AST-based (precise) via the `PkgModel` or
heuristically over the raw text.

## Adding a new rule

1. Add a function `fn my_rule(ctx: &ScanContext) -> Vec<Finding>` in the
   appropriate file under `src/analysis/rules/<category>.rs`.
2. Register it in `src/analysis/rules/mod.rs::all_rules()`.
3. AST-based rules use `ctx.model` (`PkgModel`); heuristic rules use
   `ctx.all_scripts()` via the `scan_regex` helper.
4. **Important:** path-related rules must account for `refers_to_destdir()` so
   that legitimate packaging into `$pkgdir`/`$srcdir` is not reported as system
   tampering (the most common false-positive source).

## Tests

```sh
cargo test
cargo clippy --all-targets
```

The integration tests (`tests/integration.rs`) run the binary against fixture
PKGBUILDs in `tests/fixtures/` (one clean fixture plus one per attack category,
including `cpuset/` as a reproduction of the 2025 AUR incident) and check the
expected rule IDs and exit codes. The diff logic (`added_lines`,
`analyze_changes`) is unit-tested offline.

## Out of scope

LLM-based semantic evaluation and external reputation data (maintainer/domain
reputation). The architecture (`Rule` trait, AUR RPC integration) is designed to
accommodate both later.
