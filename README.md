# Phantm — Go Rewrite Progress

**Status snapshot:** December 23, 2026

Phantm is a local, cost-optimized security scanner built around a three-tier
pipeline: AST extraction, cached threat intelligence, and targeted LLM review.
This repository is being rewritten from the original Python prototype into a
Go-only implementation.

This README records what has landed through the December 23 commit batch. The
Python implementation has been removed from `main` and is archived on the
`legacy-python` branch at tag `v0.1.0-python`. The Go rewrite is not yet an
end-to-end runnable scanner; the sections below separate completed packages
from work that is still to come.

## Completed so far

### Repository cleanup and Go module

- Removed the Python source tree, test suite, and `pyproject.toml`.
- Removed tracked AI-tooling artifacts and obsolete agent instructions
  (`.claude/`, `graphify-out/`, `.geminiignore`, `.gitattributes`,
  `AGENTS.md`, `CLAUDE.md`).
- Initialized the Go module `github.com/kashif821/phantm` targeting Go 1.26
  with a `.gitignore` for build output.
- Selected a pure-Go dependency set: `modernc.org/sqlite` for SQLite,
  Cobra for commands, `go-toml/v2` for configuration, and Bubble Tea/Lip Gloss
  for the planned interactive report view.

### Policy (`internal/policy`)

- Defines the fixed allowlist of risky Go calls that Tier 1 extracts:
  - process execution: `os/exec.Command`, `os/exec.CommandContext`,
    `syscall.Exec`, `os.StartProcess`
  - destructive file removal: `os.RemoveAll`
  - HTTP and network access: `net/http.Get`, `Post`, `PostForm`, `Head`,
    `NewRequest`, `NewRequestWithContext`, `net.Dial`, `net.DialTimeout`
  - plugins: `plugin.Open`
  - unescaped template output: `text/template.HTML`, `HTMLAttr`, `JS`,
    `JSStr`, `URL`
  - weak hashes: `crypto/md5.New`, `crypto/sha1.New`
- Extracts unique, sorted IPv4 addresses and HTTP(S) URLs from text.
- Validates finding severities (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
- Includes unit tests for the sink allowlist, artifact extraction, and
  severity handling.

### Configuration (`internal/config`)

- Uses `~/.phantm` for local state with private permissions: `config.toml`,
  `.env`, and `phantm.db`.
- Parses `.env` files and layers settings in the order:
  process environment > `~/.phantm/.env` > `~/.phantm/config.toml` > defaults.
- Supports these settings with `PHANTM_*` environment overrides:
  - `default_model`
  - `github_token`
  - `virustotal_api_key`
  - `abuseipdb_api_key`
  - `nvd_api_key`
  - `cache_virustotal_ttl_hours` (default `24`)
  - `cache_abuseipdb_ttl_hours` (default `48`)
  - `cache_nvd_ttl_days` (default `7`)
- Masks secret values in formatted output and errors using a dedicated secret
  type.
- Rejects unknown configuration keys and writes allowlisted values to
  `config.toml` through a private temporary file, `fsync`, and atomic rename.
- Adds Cobra `config show` and `config set` subcommands with secret masking.
- Includes unit tests for paths, precedence, mutations, and commands.

### Console output (`internal/ui`)

- Provides plain-text progress, warning, and success output.
- Prints scan summary metrics, including byte-based context-reduction
  percentages. Reduction is measured in bytes; no provider tokenizer is
  claimed.
- Includes unit tests for summary output and reduction math.

### Storage (`internal/storage`)

- Opens a pure-Go SQLite database without CGo.
- Initializes tables for scan history, findings, and threat-intelligence cache
  entries, with foreign keys enabled and a busy timeout.
- Persists scan records, findings, and cache entries; supports recent-scan
  queries, lookup by scan ID, findings per scan, and TTL-aware cache reads.
- Enforces private `0700`/`0600` permissions on the storage directory and
  files, rejects symlinks, and checks database ownership on Unix.
- Includes unit tests for schema setup, permissions, cache expiry, and record
  lookups.

### Scan foundations (`internal/scan`)

- **Target containment:** resolves scan targets inside the current working
  directory, rejects path escapes, and rejects symlink targets.
- **Go file collection:** walks a directory recursively for `.go` files and
  skips hidden paths, symlinked entries, and `vendor`, `node_modules`, `venv`,
  `env`, and `__pycache__` directories. Files smaller than 15 bytes or larger
  than 500 KiB are ignored.
- **Tier 1 extraction:** parses Go source with `go/parser` and `go/ast`,
  resolves import aliases, locates allowlisted risky calls, records the
  enclosing function or method, and captures call snippets (truncated to 300
  runes).
- **Fallback:** if a file cannot be parsed, falls back to line-based matching
  for the same risky sink names.
- Includes unit tests for AST extraction, fallback behavior, file filtering,
  target containment, and symlink rejection.

### Threat-intelligence clients (`internal/intel`)

- Adds an AbuseIPDB client for IP reputation checks and a VirusTotal client
  for artifact checks.
- Both clients check the local SQLite TTL cache before making an HTTP request,
  cache successful responses, URL-escape query parameters, bound response
  bodies to 2 MiB, and map authentication, rate-limit, and network failures to
  typed errors.
- Default request timeout is 30 seconds.

## Commit log through December 23

### December 21 — 10 commits

1. `chore: remove Python implementation and test suite`
2. `chore: remove AI tooling artifacts and obsolete agent docs`
3. `chore: initialize Go module and ignore build outputs`
4. `feat(policy): define risky Go sinks and artifact extraction`
5. `test(policy): cover sink allowlist, artifact extraction, and severity`
6. `feat(config): add private paths and dotenv parsing`
7. `feat(config): load layered settings and mask secrets`
8. `feat(config): add allowlisted atomic config mutations`
9. `feat(config): add config show and set commands`
10. `test(config): cover paths, precedence, mutations, and commands`

### December 22 — 5 commits

11. `feat(ui): add plain console output and scan summary metrics`
12. `test(ui): cover summary output and reduction math`
13. `feat(storage): open private SQLite database and initialize schema`
14. `feat(storage): persist scans, findings, cache, and ownership errors`
15. `test(storage): cover schema, permissions, cache expiry, and lookups`

### December 23 — 5 commits

16. `feat(scan): extract risky AST blocks and collect Go files`
17. `test(scan): cover AST extraction, fallback, and file filtering`
18. `feat(scan): validate targets and reject symlink escapes`
19. `test(scan): cover target containment, symlinks, and extraction errors`
20. `feat(intel): add cache-aware AbuseIPDB and VirusTotal clients`

### Additional December 23 update

- `docs: update README with Go rewrite progress` — replaces the old Python-era
  README with this progress snapshot.

## Not yet implemented in this snapshot

The following parts of the rewrite remain to be landed:

- Threat-intelligence context gathering, formatting, and intel tests.
- LLM provider validation, OpenAI-compatible client, retry handling, finding
  JSON parsing, and LLM tests.
- Report loading, plain-text rendering, Bubble Tea report viewer, and report
  tests.
- Tier 3 prompt builder and the end-to-end three-tier scan engine.
- Full Cobra CLI wiring, headless exit-code mapping, and the `phantm`
  executable.
- Offline end-to-end demo and sample vulnerable Go service.
- Makefile, CI workflow, release workflow, and final alpha README.

## Current package layout

```text
internal/config     paths, dotenv, layered settings, atomic mutations, config commands
internal/policy     risky sink allowlist, artifact extraction, severity validation
internal/storage    pure-Go SQLite schema, records, TTL cache, permission checks
internal/scan       target validation, Go file collection, AST extraction
internal/intel      AbuseIPDB and VirusTotal cache-aware clients
internal/ui         plain progress output and summary metrics
```

## Verification

The packages implemented so far include focused unit tests for policy,
configuration, console output, storage, and scan foundations. Tests for the
threat-intelligence context layer, LLM client, report viewer, scan engine, and
CLI arrive with those packages.

## Historical references

- `legacy-python` branch / `v0.1.0-python` tag: archived Python prototype.
- `v1.0.0`: historical Python tag, left untouched.
