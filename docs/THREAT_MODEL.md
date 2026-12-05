# Threat Model

**Project:** Dependency Guard 1.0.0
**Author:** Majid Mousavian Nezhadsadeghi
**Method:** assets, adversaries, trust boundaries, attack trees and mitigations.

---

## 1. Assets

| Asset | Why it matters |
| --- | --- |
| Developer workstation | Lifecycle scripts run with user privileges and can read SSH keys, tokens and source code. |
| CI runner | A compromised build can leak secrets to every downstream job. |
| Project files | `package.json`, lockfiles and source can be modified or exfiltrated. |
| Registry credentials | `DEPGUARD_REGISTRY_TOKEN`, `.npmrc` and npm tokens. |
| Environment secrets | `process.env` values available to install scripts. |
| Build artifacts | Malicious code can persist in published bundles. |

## 2. Adversaries

| Adversary | Capability |
| --- | --- |
| Malicious package author | Publishes a package with hostile install scripts or obfuscated code. |
| Typosquat attacker | Registers names visually similar to popular packages. |
| Compromised maintainer account | Pushes a malicious version of a legitimate package. |
| Compromised registry | Serves altered metadata or artifacts. |
| Dependency confusion attacker | Claims an internal package name on a public registry. |

## 3. Trust boundaries

```
+-----------------------------+        +---------------------------+
|  Developer machine / CI     |        |  npm registry             |
|                             |        |                           |
|  depguard (trusted)         | -----> |  metadata (semi-trusted)  |
|  npm (semi-trusted)         | <----- |  artifacts (untrusted)    |
|  package contents           |        |                           |
|  (untrusted, never executed |        +---------------------------+
|   during analysis)          |
+-----------------------------+
```

- Registry metadata is trusted for *identity and location*, not for safety.
- Artifacts are untrusted data. They are verified against the declared hash and never executed during analysis.
- Lockfiles are untrusted input: malformed structures must fail safely.
- depguard's own configuration and rule files are trusted (operator controlled).

## 4. Attack trees and mitigations

### 4.1 Malicious install script

**Attack:** `postinstall` downloads a payload and pipes it into a shell.

**Mitigations:**
- Scripts are analysed before installation.
- Critical script findings force BLOCK.
- npm always runs with `--ignore-scripts`.
- `npm rebuild` requires explicit `--allow-scripts` plus an allow-list entry.

**Residual risk:** a script with no recognizable pattern passes analysis and is still not executed by default.

### 4.2 Typosquatting

**Attack:** publish `lodahs` or a Unicode homograph of `lodash`.

**Mitigations:**
- Multiple similarity algorithms and confusable mapping.
- Scoped package analysis.
- High-confidence matches escalate to WARN and appear in the report.

**Residual risk:** a novel name with low similarity is not flagged.

### 4.3 Artifact substitution

**Attack:** the registry serves a different tarball for the same version.

**Mitigations:**
- SRI verification against `dist.integrity`.
- Local integrity store detects a changed hash for a previously seen version.
- Integrity mismatch always blocks.

**Residual risk:** if the registry also changes the declared hash, the artifact verifies. Historical observations help only when the package was seen before.

### 4.4 Archive attack

**Attack:** tarball contains `../` paths, symlinks, a decompression bomb or thousands of entries.

**Mitigations:**
- Path cleaning and prefix checks.
- Link entries rejected.
- Size, entry and depth limits.
- Context cancellation.

**Residual risk:** none known for the implemented paths; fuzzing covers the extractor.

### 4.5 Dependency confusion

**Attack:** an internal package name is registered publicly and pulled instead of the private one.

**Mitigations:**
- Registry is configurable; private names are sent only to the configured registry.
- The report shows which registry was used.
- Audit reports unusual resolved URLs.

**Residual risk:** depguard does not know an organisation's private namespace; operators must configure the correct registry and scopes.

### 4.6 Credential leakage

**Attack:** package code reads `process.env`, `.npmrc` or SSH keys.

**Mitigations:**
- Static rules flag credential access and environment-to-network flows.
- No code execution during analysis.
- depguard never logs tokens and strips them from error output.

**Residual risk:** a legitimate-looking dependency could still access secrets at runtime after installation; depguard only inspects install-time behaviour and package files.

### 4.7 Compromised tooling

**Attack:** a malicious PR or dependency weakens depguard itself.

**Mitigations:**
- Minimal dependencies (one BSD-licensed module).
- `go.sum` pinning.
- CI runs vet, race, fuzz and cross-build checks.
- Security-relevant changes require regression tests.

**Residual risk:** build environment compromise is outside the model.

## 5. Non-goals

- Detecting every malicious package.
- Proving safety.
- Protecting against a fully compromised registry that consistently rewrites hashes.
- Replacing runtime sandboxing or endpoint protection.
- Analysing code after installation.

## 6. Security invariants

1. No package code is executed during analysis.
2. No network request is made in offline mode.
3. Authorization headers are sent only to the registry host.
4. Integrity mismatch always blocks.
5. Critical findings always block.
6. Unsafe archive entries are rejected.
7. Exit codes and reports reflect the real decision.
