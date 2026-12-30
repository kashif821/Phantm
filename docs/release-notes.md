# Release notes

## v2.1.0

Phantm v2.1.0 is the fresh, fully featured release that includes the
multi-language tree-sitter scanner, policy-driven CI workflow, and prompt
efficiency improvements in one installable tool. `install.sh` defaults to this
release so `curl -fsSL https://raw.githubusercontent.com/kashif821/Phantm/main/install.sh | sh`
installs v2.1.0.

### Highlights

- **Tree-sitter AST extraction** for JavaScript/TypeScript (including JSX/TSX),
  Python, Java, Ruby, PHP, and C#. Comments, string literals, regex literals,
  and template-literal text no longer trigger false matches. Extraction
  resolves imports/aliases, namespaces, PHP `use function` aliases, Python
  multi-line/relative imports, TS `paths` from `tsconfig.json`, Ruby
  parentheses-less calls/symbols/interpolation, C# verbatim/interpolated
  strings, and Java/C# receiver types instead of suffix-matching bare calls.
- **Expanded risky-call rules** for command execution, SSRF, SQL injection,
  deserialization, path traversal, weak crypto, XSS, and template injection.
  The full per-language catalog lives in [rules.md](rules.md).
- **Project policy** via `.phantm.toml`: include/exclude globs, per-language
  enable/disable, custom rule packs and disabled rules, baseline paths,
  severity/confidence thresholds, and LLM cache settings.
- **Baselines and CI thresholds**: `--baseline`, `--update-baseline`,
  `--fail-on`, and `--min-confidence` with exit-code mapping that preserves
  existing clean/finding/LLM/security codes.
- **CI output and diff mode**: `scan --format text|json|sarif` (SARIF 2.1.0 for
  GitHub Code Scanning) and `phantm diff [base]` to scan only changed/untracked
  source files.
- **LLM efficiency**: snippet deduplication, token-budget prompt chunking,
  optional SQLite response cache keyed by model and snippet hash with TTL, and
  updated prompts requesting evidence citations and language-specific fixes.
- **Polyglot demo and tests**: offline demo covers nine files across all eight
  supported languages, with per-language golden fixtures, parser edge cases,
  fuzz coverage, and updated evaluation metrics.
- **Version and installer**: CLI fallback version is `2.1.0` and `install.sh`
  defaults to `v2.1.0` so users receive this complete build, including the
  SARIF/diff workflows and the offline polyglot demo.

### Upgrade notes

- No database migration is required; the new `llm_cache` table is created
  automatically on startup.
- Existing Go scans, reports, thresholds, and default text output remain
  compatible. Non-Go extraction is more precise, so findings based on comments
  or string literals may disappear.
- Baseline files are JSON and should be committed alongside `.phantm.toml`
  when using accepted-risk suppression in CI.

### Release assets

GitHub release `v2.1.0` publishes `.tar.gz` archives for Linux, macOS, and
Windows on `amd64` and `arm64`, plus `SHA256SUMS`. `install.sh` verifies the
checksum before installing.

## v2.0.1

Initial multi-language source scanning release with the one-line cross-platform
installer. It introduced JavaScript/TypeScript, Python, Java, Ruby, PHP, and C#
extension support and the language-aware rule catalog; v2.1.0 supersedes it
with AST-based parsers, project policy, CI output formats, diff mode, and LLM
prompt budgeting/caching.
