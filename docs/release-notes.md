# Release notes

## v2.0.1

Phantm v2.0.1 expands the scanner from Go-focused heuristics to a
multi-language, policy-driven review tool while keeping the local-first,
CGO-free single-binary install.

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
- **Polyglot demo and tests**: offline demo now covers nine files across all
  eight supported languages, with per-language golden fixtures, parser edge
  cases, fuzz coverage, and updated evaluation metrics.
- **Installer/version fixes**: CLI fallback version updated from the stale
  `0.2.0-alpha` to `2.0.1`, and `install.sh` defaults to `v2.0.1`.

### Upgrade notes

- No database migration is required; the new `llm_cache` table is created
  automatically on startup.
- Existing Go scans, reports, thresholds, and default text output remain
  compatible. Non-Go extraction is more precise, so findings based on comments
  or string literals may disappear.
- Baseline files are JSON and should be committed alongside `.phantm.toml`
  when using accepted-risk suppression in CI.

### Release assets

GitHub release `v2.0.1` publishes `.tar.gz` archives for Linux, macOS, and
Windows on `amd64` and `arm64`, plus `SHA256SUMS`. `install.sh` verifies the
checksum before installing.
