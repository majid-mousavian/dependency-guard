# Changelog

All notable changes to Dependency Guard are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-05

### Added

- npm installation gate that analyses packages before any lifecycle script runs.
- `depguard scan`, `install`, `audit`, `explain`, `version` and `help` commands.
- Typosquat engine with Levenshtein, Damerau-Levenshtein, Jaro-Winkler, token similarity, Unicode confusables and leetspeak variants.
- `package.json` and `package-lock.json` analysis for lockfile versions 1, 2 and 3.
- Static analysis rule set with 21 explainable rules.
- SRI integrity verification (SHA-512, SHA-384, SHA-256, SHA-1) and a local integrity store.
- Dependency graph findings: duplicates, missing integrity, insecure sources, install scripts, unresolved dependencies.
- Explainable risk scoring with configurable weights and thresholds.
- Policy engine with default and strict profiles, allow and block lists.
- Offline-first cache with atomic writes and advisory locking.
- Safe tarball extraction with traversal, symlink, size, depth and entry limits.
- JSON output, documented exit codes, colour detection, timeout and signal handling.
- Debian packaging, man page and bash completion.
- Bilingual README (English and Persian), technical design and threat model.
- GitHub Actions for formatting, vet, tests, race detection, cross-compilation and release builds.
- GitLab CI pipeline (`.gitlab-ci.yml`) for formatting, vet, tests, cross-compilation and tagged release artifacts.

### Security

- npm is always invoked with `--ignore-scripts`.
- Lifecycle scripts run only with `--allow-scripts` and an explicit allow-list entry.
- Registry tokens are never sent to tarball hosts other than the registry host.
- Integrity mismatch and critical findings always block installation.

### Testing

- Unit tests for every engine.
- Integration tests against a local fake registry.
- End-to-end CLI tests with real exit codes.
- Fuzz tests for names, manifests, lockfiles, paths, configuration and archives.
- Security tests for path traversal, symlinks, archive bombs and command injection.
