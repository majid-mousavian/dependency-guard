# Quality Assurance Report

**Project:** Dependency Guard
**Version:** 1.0.0
**Date:** 2026-12-05
**Author:** Majid Mousavian Nezhadsadeghi

This report records what was actually executed, what passed, what was not run and why. No test result below is simulated.

---

## 1. Environment

| Item | Value |
| --- | --- |
| Operating system | Linux 5.10.134-013.15.kangaroo.al8.x86_64 (build sandbox) |
| Architecture (executed) | amd64 |
| Go | go1.27.4 linux/amd64 |
| Node.js | v24.23.0 |
| npm | 11.21.3 |
| CPU | 2 vCPU |
| Privileges | unprivileged user; no root, no VM |

---

## 2. Test inventory

| Metric | Value |
| --- | --- |
| Go source files | 43 |
| Non-test lines of Go | 4,858 |
| Test lines of Go | 2,556 |
| Test functions | 132 |
| Fuzz targets | 10 |
| Benchmarks | 5 |
| Packages with tests | 15 |

Test layers present:

- Unit tests for configuration, cache, npm name/manifest/lockfile parsing, registry client, archive extraction, typosquat algorithms, static analysis, integrity, dependency graph, risk, policy, resolver, report and CLI.
- Integration tests for scan and install against a local fake registry.
- End-to-end tests that build the real binary and execute it with real exit codes.
- Fuzz tests for package names, manifests, lockfiles, paths, archives, configuration and static analysis.
- Security tests for path traversal, absolute paths, symlinks, archive bombs, oversize entries, depth limits and command injection.
- Offline privacy tests that assert zero HTTP requests in offline mode.

---

## 3. Results

### 3.1 Formatting and static analysis

| Check | Result |
| --- | --- |
| `gofmt -l .` | clean (no output) |
| `go vet ./...` | pass |
| `staticcheck ./...` | pass (0 findings after fixing 2 initial findings) |
| `govulncheck ./...` | No vulnerabilities found |

### 3.2 Tests

| Command | Result |
| --- | --- |
| `go test ./...` | all packages pass |
| `go test -race ./...` | all packages pass, no data races |

Test counts by outcome: 132 executed, 132 passed, 0 failed.

### 3.3 Fuzzing

Each target ran for 12-16 seconds with no crash, panic or hang.

| Target | Package | Execs | Result |
| --- | --- | --- | --- |
| FuzzParsePackageName | internal/npm | 13,589 | pass |
| FuzzParseManifest | internal/npm | 103,601 | pass |
| FuzzParseLockfile | internal/npm | 55,831 | pass |
| FuzzSafeRelPath | internal/security | 465,574 | pass |
| FuzzExtractArchive | internal/security | 19,211 | pass |
| FuzzParseConfig | internal/config | 207,114 | pass |
| FuzzNormalizeName | internal/typosquat | 139,800 | pass |
| FuzzAnalyzeBytes | internal/analyzer | 14,937 | pass |

### 3.4 Coverage

| Package | Coverage |
| --- | --- |
| internal/analyzer | 75.8% |
| internal/audit | 79.8% |
| internal/cache | 73.0% |
| internal/cli | 44.2% (covered by e2e tests) |
| internal/config | 83.3% |
| internal/dependency | 90.9% |
| internal/enforcement | 62.6% |
| internal/integrity | 84.8% |
| internal/npm | 78.3% |
| internal/policy | 94.9% |
| internal/report | 72.0% |
| internal/resolver | 75.4% |
| internal/risk | 69.2% |
| internal/scan | 65.1% |
| internal/security | 78.8% |
| internal/typosquat | 87.3% |

### 3.5 Build

| Check | Result |
| --- | --- |
| `go build ./...` | pass |
| linux/amd64 build | pass (7.3 MB stripped) |
| linux/arm64 cross-build | pass (6.7 MB stripped) |
| `make build` | pass |
| `make cross` | pass |

### 3.6 Debian packaging

| Check | Result |
| --- | --- |
| `dpkg-deb --build` (amd64) | pass |
| `dpkg-deb --build` (arm64) | pass |
| `dpkg-deb --info` | valid control, md5sums and metadata |
| `dpkg-deb -x` extraction | pass |
| Binary from extracted package | runs, `depguard version` correct |
| Man page gzip integrity | pass |
| Bash completion syntax (`bash -n`) | pass |
| `dpkg -i` install | NOT RUN: no root in the sandbox |
| `dpkg -r` removal | NOT RUN: no root in the sandbox |
| `dpkg-buildpackage` | NOT RUN: debhelper is not installed |
| `lintian` | NOT RUN: lintian is not installed |

### 3.7 Real registry checks

| Check | Result |
| --- | --- |
| `scan lodash --online` | pass, ALLOW, integrity verified, 1054 files analysed |
| `scan express --online` | pass, ALLOW |
| `scan ms --online` | pass, ALLOW |
| `install lodash@4.17.21 --online` | pass, npm ran with `--ignore-scripts`, version installed |
| `audit` on a generated lockfile | pass, 1 allowed |

### 3.8 Performance

Warm cache, 10 runs each:

| Operation | P50 | P95 |
| --- | --- | --- |
| `scan ms` | 8 ms | 9 ms |
| `scan express` | 95 ms | 96 ms |
| `scan lodash` (1054 files) | 1285 ms | 1308 ms |

Benchmarks (`-benchtime=1s`):

| Benchmark | Result |
| --- | --- |
| Typosquat analysis over 226 targets | 394,163 ns/op, 322,906 B/op |
| Levenshtein | 592 ns/op |
| Jaro-Winkler | 175 ns/op |
| Static analysis of a 4-line file | 97,344 ns/op |

---

## 4. Security audit results

| Area | Result |
| --- | --- |
| No package code executed during analysis | verified by design and tests |
| Offline mode network requests | 0 (asserted in tests) |
| Authorization header leakage | prevented; test asserts no header on a foreign tarball host |
| Command injection | npm invoked with argument slices; version must match strict semver |
| Path traversal / Zip Slip | rejected; tests cover `..`, absolute paths and backslashes |
| Symlink abuse | link entries rejected |
| Archive bomb | total and per-file size limits enforced |
| Token logging | tokens are never logged; errors contain no headers |
| Temporary files | staging directory removed with `defer os.RemoveAll` |

---

## 5. Not run and why

| Item | Status | Reason |
| --- | --- | --- |
| Debian package installation on real Debian | NOT RUN | unprivileged sandbox, no root |
| Kali Linux installation test | NOT RUN | no Kali VM available |
| `dpkg -i` / `dpkg -r` | NOT RUN | requires root |
| `dpkg-buildpackage` | NOT RUN | debhelper not installed |
| `lintian` | NOT RUN | not installed |
| arm64 binary execution | NOT RUN | amd64 host only; cross-build verified |
| Signed release artifacts | NOT DONE | no signing key configured |

---

## 6. Known limitations

1. Static analysis produces indicators, not proof of malice or safety.
2. Only npm is supported in 1.0.0.
3. No signature, provenance or attestation verification.
4. Lifecycle scripts are skipped by default; packages requiring them need `--allow-scripts` and an allow-list entry.
5. `audit` does not re-download artifacts.
6. The typosquat target list is curated, not live data.
7. A registry that rewrites both artifact and hash can still serve malicious content.
8. The Debian maintainer email uses the reserved `example.invalid` domain and must be replaced before official packaging.
9. The repository URL is not embedded in packaging metadata because the final hosting location is not part of the build input.

---

## 7. Release readiness

**CONDITIONALLY READY**

All mandatory code, test, static analysis, build and packaging-validation gates passed in this environment. The remaining conditions are environmental, not functional:

- Real Debian/Kali installation and removal were not executed (no root, no VM).
- arm64 was cross-built but not executed.
- Release artifacts are not cryptographically signed.
- The Debian maintainer email must be replaced before any official submission.

Once these conditions are addressed (or explicitly accepted), the project meets the defined release criteria.
