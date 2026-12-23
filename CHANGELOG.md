# Changelog

## 0.1.0 - 2026-12-23

### Added
- Zero-dependency C11 static auditor with 25 rules: `RT001`–`RT013` (contract traps), `BG001`–`BG007` (TCB escapes, AnTT holes, stale caches), and `DF001`–`DF005` (refinement diffs).
- Pure C11 SHA-256 manifest exporter (`--format manifest`), OASIS SARIF 2.1.0 output (`--format sarif`), JSON output (`--format json`), and `--hook` exit code `2` mode.
- `diff --emit-antt-project <dir>` generator outputting `antt-project.json` and `Lib.antt` refinement proof stubs.
- Minimal single-line JSON-RPC 2.0 stdio MCP server (`rattlegate mcp`) exposing `rattlegate_scan` and `rattlegate_explain_rule`.
- Hardened `Makefile` build flags and ASan/UBSan test suite (`tests/test_rattlegate.c`, 7 suites).
- Composite GitHub Action (`action.yml`), CI workflow (`.github/workflows/ci.yml`), MIT `LICENSE`, and `.gitignore`.

### Fixed
- Guarded `RT006` `self` detection with word boundaries so parameters like `myself` do not trigger false matches.
- Handled escaped char literals (e.g., `'\n'`) in `RT002` checks.
- Tracked generic angle-bracket depth and word boundaries in `RT013` parameter parsing so `HashMap<u32, u32>` and `MyCellId` do not confuse the check.
- Fixed escaped backslashes in `BUILD.bazel` string literals before `#` comment stripping.
- Added `snprintf` truncation checks in directory walking and `rg_write_antt_project()`, plus JSON escaping for `project_name` and file write error checks.
- Stripped comments before `diff` parsing and bounded `const` scanning to the current declaration (`;` before `=`).
- Moved `rg_json_write_escaped()` into `src/analyzer.c` so core library targets link without `src/main.c`.
- Rejected missing or unknown `--format` and `--emit-antt-project` CLI arguments with exit code `1`.
- Drained oversized MCP request lines (> 8,191 bytes) and returned JSON-RPC error `-32700` instead of parsing the tail as a second message.
