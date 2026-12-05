# Technical Design

**Project:** Dependency Guard (`depguard`)
**Version:** 1.0.0
**Author:** Majid Mousavian Nezhadsadeghi
**Language:** Go 1.27
**Scope of this document:** architecture, security controls, data flows and trade-offs of the 1.0.0 release.

---

## 1. Goals

1. Inspect npm packages before any lifecycle script executes.
2. Produce an explainable ALLOW / WARN / BLOCK decision.
3. Work fully offline once metadata and artifacts are cached.
4. Send no telemetry and no data to a vendor service.
5. Fail safely on unsupported or malformed input.
6. Be maintainable: small packages, explicit errors, minimal dependencies.

## 2. Non-goals

- Proving that a package is safe or malicious.
- Replacing npm, code review, registry security or endpoint protection.
- Supporting pip, Cargo or Maven in 1.0.0.
- Sandboxing arbitrary install scripts.
- Windows or macOS support.

## 3. Architecture

```
CLI (internal/cli)
  |
  +-- config ----------------> validated configuration
  +-- cache ------------------> atomic JSON store + artifact cache
  +-- scan -------------------> orchestration of one package inspection
  |     +-- npm --------------> name parsing, manifests, registry client
  |     +-- resolver --------> semver selection from a packument
  |     +-- security --------> safe tarball extraction
  |     +-- analyzer --------> static rules
  |     +-- typosquat -------> name similarity
  |     +-- dependency ------> lockfile graph
  |     +-- integrity -------> SRI verification
  |     +-- risk ------------> weighted score
  |     +-- policy ----------> decision
  +-- audit ------------------> lockfile tree audit
  +-- enforcement ------------> controlled npm install
  +-- report -----------------> text and JSON output
```

Dependencies flow inward: `report` depends on nothing, `policy` depends on `risk` and `config`, `scan` composes everything. `npm` does not import `scan` or `enforcement`, which keeps the adapter reusable for future package managers.

## 4. Package adapter contract

An adapter must provide:

- Name parsing and validation.
- Manifest parsing.
- Lockfile parsing (or an explicit "unsupported" error).
- Registry metadata and artifact acquisition.
- Integrity semantics.

The npm adapter implements these in `internal/npm`. Adding pip or Cargo means implementing the same surface and wiring a new adapter into `scan`; the risk, policy, report and cache layers are package-manager agnostic.

## 5. Artifact acquisition and identity

1. Resolve the packument from the configured registry (or the local cache).
2. Select an exact version using a subset of npm semver (`^`, `~`, comparators, wildcards, `||`).
3. Download `dist.tarball`.
4. Verify the bytes against `dist.integrity` using SRI parsing.
5. Only after verification, cache the artifact and extract it.

Authorization is attached only when the tarball host equals the registry host. This prevents token leakage to a CDN.

Residual risk: between analysis and installation, npm performs its own resolution. depguard mitigates this by installing the exact verified version and by relying on lockfile integrity entries when present. It does not re-verify every transitive tarball.

## 6. Static analysis

Rules are regular expressions compiled at startup from an embedded JSON document (`internal/analyzer/rules/default-rules.json`). Each rule has:

- `id`, `title`, `severity`, `scope` (`file`, `script`, `both`), `pattern`, `message`, `explanation`.

The scanner:

- Walks the extracted `package/` directory.
- Skips `node_modules`, `.git`, binary files (NUL byte in the first 512 bytes) and files above the size limit.
- Applies rules to text content and records file, line and snippet.
- Caps findings to bound memory.

Regexes are RE2 compatible: no backreferences or lookarounds. Rules are indicators; false positives are expected and documented.

## 7. Typosquat engine

Signals:

- Levenshtein distance.
- Damerau-Levenshtein (optimal string alignment).
- Jaro-Winkler similarity.
- Token Jaccard similarity after splitting on non-alphanumerics.
- Unicode NFKC normalization plus a confusable map (Cyrillic, Greek and Latin lookalikes).
- Leetspeak substitution variants (`0→o`, `1→l`, `3→e`, ...).

Score:

```
base     = 0.40 * levenshtein_similarity + 0.35 * jaro_winkler + 0.25 * token_similarity
result   = max(base, 0.95 * damerau_similarity) * 100
```

Adjustments:

- Equal length and distance 1 → at least 90.
- Equal length and distance 2 → at least 74.
- Confusable characters and score ≥ 55 → +25 (capped at 100).
- Leetspeak variant and score ≥ 55 → +10 (capped at 100).
- Length ratio below 0.6 → score × 0.6.
- Exact unscoped name under a non-standard scope → 100.

Name similarity alone can never block installation.

## 8. Risk model

Each category contributes `weight × factor`:

| Category | Factor source |
| --- | --- |
| Typosquat | best match score / 100 |
| Scripts | severity of script findings (none 0.15, low 0.2, medium 0.4, high 0.7, critical 1.0) |
| Static | highest severity (low 0.2, medium 0.5, high 0.8, critical 1.0) |
| Publisher | maintainer count, repository presence, account age (online only) |
| Version anomaly | deprecated, published < 7 days |
| Integrity | verified 0, declared 0, missing 0.5, unverified 0.3, mismatch 1.0 |
| Dependency | highest structural finding severity |

The sum is clamped to 0-100. Levels: `<25` low, `<50` medium, `<70` high, otherwise critical. The score is ordinal, not a probability.

## 9. Policy

Hard blocks:

- Integrity mismatch.
- Critical static finding.
- Critical lifecycle finding.
- Block list match.

Thresholds: default WARN 40 / BLOCK 70; strict WARN 25 / BLOCK 55. An allow list suppresses score-based decisions but never integrity or critical findings. Name similarity alone caps at WARN.

## 10. Installation gate

1. Run the full scan.
2. Stop on BLOCK.
3. On ALLOW or WARN, run `npm install <name>@<version> --ignore-scripts --no-audit --no-fund --save-exact`.
4. Verify the installed manifest version.
5. Run `npm rebuild <name>` only if `--allow-scripts` was passed and the package is in `allowed_script_packages` and has no high or critical script findings.
6. Record the verified install in the cache.

npm is executed with `exec.CommandContext` and an argument slice. No shell is involved, the version must match a strict semver regular expression, and stdin is never inherited.

## 11. Cache and locking

Location: `${XDG_CACHE_HOME:-$HOME/.cache}/depguard`.

- `registry/<name>.json` — packuments, 24 hour TTL.
- `tarballs/<name>/<version>.tgz` — verified artifacts.
- `integrity.json` — every hash observed per name@version.
- `verified.json` — installed and verified packages.

Writes are atomic: write to a temporary file in the same directory, fsync, rename. Read-modify-write sequences hold an advisory `flock` on a lock file. File permissions are 0600 for data and 0700 for directories.

## 12. Archive safety

`internal/security.ExtractTarGz` enforces:

- Cleaned relative paths only; no absolute paths, `..` segments, backslashes or NUL bytes.
- Symlink and hardlink entries are rejected.
- Per-file size limit, total decompressed size limit, entry count limit and depth limit.
- Destination prefix check after join.
- Context cancellation between entries.

## 13. Error handling and exit codes

Errors are wrapped with context and never include tokens or authorization headers. Exit codes: 0 allow, 1 warn, 2 block, 3 error, 130 interrupted. `SIGINT` and `SIGTERM` cancel the context; child processes are killed by `exec.CommandContext`.

## 14. Performance budgets

| Operation | Budget |
| --- | --- |
| Metadata fetch | `timeout_seconds` (default 30 s) |
| Artifact download | 256 MB cap |
| Extraction | 20,000 entries, depth 32 |
| Static analysis | 32 MB per file, 2,000 findings cap |
| Audit | 500 packages per run |

Measured P50/P95 and benchmarks are recorded in `README.md` and `docs/QA_REPORT.md`.

## 15. Testing strategy

- Unit tests for every engine.
- Integration tests against a local fake registry (`internal/testutil`).
- End-to-end tests that build and execute the real binary (`tests/e2e`).
- Fuzz tests for names, manifests, lockfiles, paths, config and archives.
- Security tests for traversal, symlinks, bombs, oversize input and command injection.
- Offline privacy tests that assert zero HTTP requests.

## 16. Debian packaging

The package is built from a staged tree:

```
/usr/bin/depguard
/usr/share/man/man1/depguard.1.gz
/usr/share/bash-completion/completions/depguard
/usr/share/doc/depguard/...
```

`dpkg-deb --build` validates the package. A debhelper-compatible `debian/` directory is included for maintainers who have `dpkg-buildpackage` available.

## 17. Release process

1. All quality gates pass.
2. Tag `vX.Y.Z`.
3. Build linux/amd64 and linux/arm64 with `-trimpath` and stripped symbols.
4. Generate SHA-256 checksums.
5. Build the Debian package.
6. Attach source, binaries, checksums, package and release notes to the GitHub release.

Signing is recommended when a signing key is available; 1.0.0 does not claim signed artifacts.
