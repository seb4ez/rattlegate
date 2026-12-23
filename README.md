# RattleGate

[![CI](https://img.shields.io/github/actions/workflow/status/seb4ez/rattlegate/ci.yml?branch=main&label=CI)](https://github.com/seb4ez/rattlegate/actions/workflows/ci.yml)
![C11](https://img.shields.io/badge/C-11-555555)
[![License MIT](https://img.shields.io/badge/license-MIT-dfb317)](LICENSE)

Zero-dependency C11 static auditor, contract-diff gate, and stdio MCP server for [Anthropic Rattle](https://github.com/anthropics/rattle) repositories (`v0.1.0`).

Build and run the test suite on Linux, macOS, or WSL:

```bash
make test
./rattlegate scan /path/to/rattle-repo
```

RattleGate links against no external libraries (standard C11 plus POSIX `dirent.h` and `sys/stat.h`). It scans `.rt`, `.antt`, `BUILD`/`BUILD.bazel`, `.axioms`, and stale AnTT cache directories read-only, exports SARIF 2.1.0 and SHA-256 manifests, and diffs old vs. new `.rt` contracts to emit AnTT refinement stubs.

## Why It Exists

Formal builds can still pass with misleading contracts or unchecked build flags. Common failure modes include pattern traps that bind fresh wildcards (`Some LIMIT`), `proved = False` in `BUILD.bazel`, committed `.axioms` or `.cache` directories, and SemVer contract edits that silently weaken `ensures` clauses or tighten `requires`.

RattleGate flags 25 rules across those three areas before a commit or CI run proceeds.

## Rules

| Group | Rules | Severity | What it checks |
| :--- | :--- | :--- | :--- |
| Contract traps | `RT001`–`RT004`, `RT006`, `RT007`, `RT009`, `RT010`, `RT012`, `RT013` | `error` | Wildcard constant and literal patterns, `let` variant traps, unspaced AnTT operators, `.now` on `&mut` in `ensures`, tautological `ensures` / vacuous `requires`, `#[tactic]` in `.rt`, `.new` in `requires`, `requires run ensures`, `≡` on opaque interior-mutability params |
| Contract warnings | `RT005`, `RT008`, `RT011` | `warning` | ASCII `==`/`!=`, `/ 0`, inline `--`, unbounded allocations / `out_of_memory()`, existentials over `types.<Struct>` |
| TCB escapes | `BG001`, `BG002`, `BG005`–`BG007` | `error` | `proved = False`, non-empty `unproved`/`unproved_tests`, AnTT holes `?name` and `{! ... !}`, stale `.cache`/`.antt-cache`/`.axioms`, `rattle_join` |
| TCB warnings | `BG003`, `BG004` | `warning` | Non-empty `axioms = [...]`, `unsafe`, `extern "..."`, `#![dialect(Rust)]`, `#[unconfined]`, `#[partial]` |
| Refinement diffs | `DF001`–`DF005` | `error` | Modified `requires`/`ensures`, effect downgrades (`#[total]` to `#[partial]`), stripped `ensures`, and `const` value drift referenced as `types.<CONST>` |

Inspect any rule from the CLI:

```bash
./rattlegate explain all
./rattlegate explain RT001
```

## Build and Run

Requires `gcc` or `clang` with C11 support and a POSIX environment (Linux, macOS, WSL, or MSYS2).

```bash
make         # Builds hardened binary ./rattlegate
make test    # Builds ./rattlegate and runs ASan/UBSan test binary ./test_asan
make clean   # Removes built binaries
```

Common commands:

```bash
./rattlegate --version
./rattlegate scan /path/to/rattle-repo
./rattlegate scan /path/to/rattle-repo --format json
./rattlegate scan /path/to/rattle-repo --format manifest
./rattlegate scan /path/to/rattle-repo --format sarif > rattlegate.sarif
./rattlegate scan /path/to/rattle-repo --hook
./rattlegate diff old.rt new.rt --emit-antt-project ./refinement_check
```

`scan` and `diff` exit `0` when there are zero `error` findings (warnings alone still exit `0`), `1` on blocking errors or invalid arguments, and `2` on blocking errors when `--hook` is passed.

## MCP Server

Start the stdio JSON-RPC 2.0 MCP server (`rattlegate_scan` and `rattlegate_explain_rule`):

```bash
./rattlegate mcp
```

Example client configuration:

```json
{
  "mcpServers": {
    "rattlegate": {
      "command": "/path/to/rattlegate",
      "args": ["mcp"]
    }
  }
}
```

## GitHub Action

Add the composite action to a workflow:

```yaml
- uses: seb4ez/rattlegate@v0.1.0
  with:
    path: "."
    sarif-file: "rattlegate.sarif"
```

## Safety Boundaries

- `scan` opens target files read-only. Only `diff --emit-antt-project <dir>` writes files (`antt-project.json` and `Lib.antt`).
- `rg_read_file_bounded()` caps reads at 16 MiB per regular file and replaces embedded NUL bytes with spaces before text scanning.
- Directory traversal uses `lstat()`, stops at depth 32, skips symlinked directories and broken symlinks, and drops paths longer than the fixed buffer instead of truncating them.
- `Makefile` builds `./rattlegate` with `-Wall -Wextra -Werror -Wformat=2 -Wshadow -fstack-protector-strong -D_FORTIFY_SOURCE=2`, and `./test_asan` with `-fsanitize=address,undefined`.

## Known Limits

- Lexical and structural scanner, not a full Rattle or AnTT parser. Complex macros, nested expressions, or aliased types can produce false positives or misses.
- POSIX-only build (`dirent.h`, `sys/stat.h`, `lstat`). Native MSVC is not supported; use WSL or Linux CI on Windows.
- `diff` matches functions by name within a single `.rt` file pair rather than across renamed modules.
- The stdio MCP server handles single-line JSON-RPC 2.0 requests up to 8,191 bytes; oversized lines return error `-32700` and are discarded.
- `scan --format manifest` skips SHA-256 hashing for `.axioms` and cache directories because they are flagged directly as `BG006`.

## Tests

The test suite runs offline under AddressSanitizer and UndefinedBehaviorSanitizer (7 suites covering SHA-256 NIST vectors, clean regressions, `RT001`–`RT013`, `BG001`–`BG007`, `DF001`–`DF005`, malformed 20 KB input, and v0.1.0 edge cases):

```bash
make test
```

Read-only smoke test against `anthropics/rattle` (shallow clone, compiler never executed): scanned `51,403` files (`8,002` `.rt`, `41,355` `.antt`, `2,046` `BUILD`/`BUILD.bazel`) in `13.2 s` on a cloud Linux runner with valid SARIF 2.1.0 output and zero ASan/UBSan/LeakSanitizer errors. Raw findings on compiler repositories include `tests/` fixtures and `third_party/` files.

## License

MIT
