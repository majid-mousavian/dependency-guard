# Dependency Guard

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Version](https://img.shields.io/badge/version-1.0.0-informational)
![Platform](https://img.shields.io/badge/platform-Linux%20(amd64%20%7C%20arm64)-lightgrey)
![Language](https://img.shields.io/badge/language-Go-00ADD8)

**English** · [فارسی](#فارسی)

**A privacy-first, local-first software supply chain security tool that inspects npm dependencies *before* their installation scripts run.**

Dependency Guard (`depguard`) resolves the exact package artifact, verifies its integrity, extracts it with defensive limits, analyses its code and manifests **without executing anything**, scores the evidence with an explainable model, and then allows, warns or blocks the installation.

It is a defensive layer, not a replacement for registry security, code review or endpoint protection.

## Author

**Created and maintained by Majid Mousavian Nezhadsadeghi.**

## Table of contents

- [Key features](#key-features)
- [How it works](#how-it-works)
- [Installation](#installation)
- [Installing on Kali Linux](#installing-on-kali-linux)
- [Quick start](#quick-start)
- [Commands, flags and exit codes](#commands-flags-and-exit-codes)
- [Configuration](#configuration)
- [Offline and online modes](#offline-and-online-modes)
- [Risk assessment](#risk-assessment)
- [Detection rules](#detection-rules)
- [Using it in CI](#using-it-in-ci)
- [Privacy](#privacy)
- [Limitations](#limitations)
- [Supported platforms](#supported-platforms)
- [Building and testing](#building-and-testing)
- [Documentation](#documentation)
- [Roadmap](#roadmap)
- [Contributing and security reports](#contributing-and-security-reports)
- [License](#license)

## Key features

- **Install gate for npm.** Packages are inspected before `npm install` runs. npm is always invoked with `--ignore-scripts`.
- **Typosquatting detection.** Levenshtein, Damerau-Levenshtein, Jaro-Winkler, token similarity, Unicode confusables and leetspeak variants, with scoped-package support (226 bundled popular-package targets).
- **Manifest analysis.** `package.json` and `package-lock.json` (lockfile versions 1, 2 and 3), including `preinstall`, `install`, `postinstall` and `prepare` scripts.
- **Static analysis without execution.** 21 explainable rules covering shell execution, remote payloads, dynamic code evaluation, obfuscation, credential access, persistence and destructive commands.
- **Integrity verification.** SRI verification (SHA-512, SHA-384, SHA-256, SHA-1) plus a local integrity store that detects the same version appearing with a different hash.
- **Dependency graph analysis.** Duplicate versions, missing integrity data, insecure or non-registry sources, install scripts and unresolved dependencies.
- **Explainable risk engine.** Weighted scoring from 0 to 100 with `ALLOW` / `WARN` / `BLOCK` decisions and a written reason for every decision.
- **Offline by default.** No network request and no telemetry. The optional `--online` mode talks only to the registry you configure.
- **CI friendly.** JSON output, documented exit codes, no colour when output is not a terminal, timeout and signal handling.
- **Debian ready.** Man page, bash completion and Debian packaging for Debian, Kali Linux, Ubuntu and Linux Mint.

## How it works

```text
install request
      |
      v
1. parse the package spec and validate the name
2. resolve an exact version + tarball URL + integrity hash
3. download the artifact into a temporary staging area
4. verify the artifact hash against the registry record
5. extract with path traversal, symlink, size and depth limits
6. read package.json and analyse lifecycle scripts
7. run static analysis on package files (no execution)
8. analyse the dependency graph and name similarity
9. score the evidence and apply policy (ALLOW / WARN / BLOCK)
10. install with npm --ignore-scripts, or stop
```

Security principles:

1. **Security before convenience.** Lifecycle scripts are never executed by default.
2. **Evidence before claims.** Every decision lists the findings that produced it.
3. **Absence of evidence is not evidence of safety.** A clean scan lowers uncertainty; it does not prove a package is benign.
4. **Local first.** Analysis runs on your machine.
5. **Fail safe.** Unsupported lockfiles, unsafe archives, integrity mismatches and malformed metadata stop the process.

## Installation

Requirements: Linux (amd64 or arm64). Node.js with npm 7+ is needed only for `depguard install`.

### Option 1: Release binary

Download the archive for your architecture and the `SHA256SUMS` file from the repository's **Releases** page, then verify and install:

```bash
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf depguard_1.0.0_linux_amd64.tar.gz     # use linux_arm64 on ARM
cd depguard_1.0.0_linux_amd64
sudo install -m 0755 depguard /usr/local/bin/depguard
depguard version
```

Optional man page:

```bash
sudo install -d /usr/local/share/man/man1
sudo install -m 0644 man/depguard.1 /usr/local/share/man/man1/depguard.1
```

### Option 2: Debian package

```bash
sudo apt install ./depguard_1.0.0_amd64.deb     # or ..._arm64.deb
depguard version
```

The package installs `/usr/bin/depguard`, the man page, documentation in `/usr/share/doc/depguard` and bash completion.

### Option 3: Build from source

Requirements: Go 1.27 or newer, GNU make, git.

```bash
git clone https://github.com/majid-mousavian/dependency-guard.git
cd dependency-guard
make build
sudo make install          # installs to /usr/local by default
```

## Installing on Kali Linux

Dependency Guard targets Kali Linux (rolling) on both **amd64** and **arm64** (for example Raspberry Pi or ARM virtual machines). It is a statically linked binary with no systemd dependency, and it does not need root to run.

> **Note:** Dependency Guard is **not** part of the official Kali repositories. The steps below install it from a release file. Install-time testing on a live Kali system has not been run yet; see [docs/QA_REPORT.md](docs/QA_REPORT.md).

**1. Check your architecture**

```bash
dpkg --print-architecture      # prints amd64 or arm64
```

**2. Download and verify** the matching `.deb` and `SHA256SUMS` from the Releases page, then:

```bash
sha256sum -c --ignore-missing SHA256SUMS
```

**3. Install**

```bash
sudo apt install ./depguard_1.0.0_amd64.deb     # or ./depguard_1.0.0_arm64.deb
depguard version
man depguard
```

**4. Install npm** (only needed for `depguard install`; `scan` and `audit` do not need it):

```bash
sudo apt install npm
```

**Uninstall:** `sudo apt remove depguard`

**No `.deb`?** Use the release tarball (Option 1 above) or build from source. If you build from source on Kali, check `go version`: if it is older than 1.27, install a newer Go from <https://go.dev/dl/> before running `make build`.

## Quick start

```bash
# Inspect a package without executing it (offline if cached)
depguard scan lodash

# Inspect with registry access allowed
depguard scan lodash --online

# Analyse, then install with lifecycle scripts disabled
depguard install lodash@4.17.21 --online

# Analyse only, do not install
depguard install lodash --online --dry-run

# Audit the current project's lockfile
depguard audit

# Re-assess a cached package and print the reasons
depguard explain lodash

# Machine-readable output
depguard audit --json
```

Example output (shortened):

```text
Dependency Guard 1.0.0
Package     demo@1.0.0
Mode        online
Integrity   verified
Decision    BLOCK
Risk        100/100 (critical)

Findings
  [critical] lifecycle curl-pipe-shell
      Remote script piped into a shell
      evidence: package.json:scripts.postinstall:1

Reasons
  - a lifecycle script contains a critical-severity indicator
  - risk score 100/100 reaches the block threshold 70
```

## Commands, flags and exit codes

| Command | Description |
| --- | --- |
| `depguard scan <package>` | Analyse a package without executing its code. |
| `depguard install <package>` | Analyse first, then run a controlled installation. |
| `depguard audit` | Audit the dependency tree of a project. |
| `depguard explain <package>` | Re-assess a cached package and print the reasons. |
| `depguard version` | Show version, commit, build date and runtime information. |
| `depguard help` | Show the command overview. |

| Flag | Applies to | Description |
| --- | --- | --- |
| `--online` | scan, install, audit | Allow registry requests (offline is the default). |
| `--strict` | scan, install, audit | Use the strict policy thresholds. |
| `--json` | all | Print JSON instead of text. |
| `--no-color` | all | Disable coloured output. |
| `--config <file>` | all | Load a configuration file. |
| `--registry <url>` | scan, install, audit | Override the npm registry. |
| `--timeout <sec>` | all | Timeout for registry requests and npm commands. |
| `--path <dir>` | audit | Project directory to audit. |
| `--allow-scripts` | install | Run approved lifecycle scripts after review. |
| `--dry-run` | install | Analyse without installing. |

| Exit code | Meaning |
| --- | --- |
| 0 | Success, package allowed. |
| 1 | Completed with warnings. |
| 2 | Blocked by policy. |
| 3 | Usage or runtime error. |
| 130 | Interrupted (Ctrl+C). |

## Configuration

Configuration is optional. A JSON file can override the built-in defaults:

```json
{
  "registry": "https://registry.npmjs.org",
  "timeout_seconds": 30,
  "weights": {
    "typosquat": 25,
    "scripts": 15,
    "static": 25,
    "publisher": 10,
    "version_anomaly": 5,
    "integrity": 15,
    "dependency": 5
  },
  "policy": {
    "warn_threshold": 40,
    "block_threshold": 70,
    "strict_warn_threshold": 25,
    "strict_block_threshold": 55,
    "allow_list": [],
    "block_list": [],
    "allowed_script_packages": []
  }
}
```

```bash
depguard scan lodash --config ./depguard.json
```

Weights are relative contributions to a 0–100 score, not probabilities. Thresholds must satisfy `warn < block`. For a private registry set `registry` and provide the token in the `DEPGUARD_REGISTRY_TOKEN` environment variable; it is sent only to the registry host, never to a tarball CDN.

## Offline and online modes

**Offline is the default.** No network request is made and nothing is sent to any vendor server. Registry metadata and verified artifacts are stored in `~/.cache/depguard` and reused, so a package scanned once with `--online` can be re-analysed offline later. If nothing is cached, `scan` fails with a clear message instead of silently going online.

**Analysis and installation are different.** Analysis can be fully offline. `depguard install` without `--online` passes `--offline --prefer-offline` to npm, so it succeeds only if npm can satisfy the request from its own cache.

With `--online`, requests go directly to the configured registry (no proxy service). Only package metadata and the artifact are requested. Metadata is cached for 24 hours, and the output reports `Mode: online`.

## Risk assessment

| Category | Default weight | Evidence |
| --- | --- | --- |
| Name similarity | 25 | Typosquat score against popular packages. |
| Lifecycle scripts | 15 | Install-time scripts and their findings. |
| Static analysis | 25 | Highest severity found in package files. |
| Publisher | 10 | Maintainer count, repository, account age (online only). |
| Version anomaly | 5 | Deprecated version, publication younger than 7 days. |
| Integrity | 15 | Verified, declared, missing, mismatched or unverified artifact. |
| Dependency graph | 5 | Structural findings in the lockfile. |

Hard rules override the score: an integrity mismatch, a critical static finding, a critical lifecycle-script finding or a block-listed package **always blocks**. Name similarity alone can never block; it can only escalate to a warning.

The score is an ordinal prioritisation aid, not a calibrated probability.

## Detection rules

Findings are indicators, not proof. Each has a rule id, severity (`critical`, `high`, `medium`, `low`, `info`), file, line and snippet. Families include: remote scripts piped into a shell, executables downloaded from remote URLs, `eval` / `Function` usage, encoded payload evaluation, child-process execution, PowerShell primitives, obfuscation, environment variables near network calls, SSH key and sensitive file access, network or shell use in lifecycle scripts, cryptomining indicators, destructive filesystem commands, and permission changes or persistence on system paths.

## Using it in CI

Any non-zero exit code fails a CI step: `1` means warnings, `2` means blocked.

GitHub Actions:

```yaml
- name: Audit dependencies
  run: depguard audit --path . --json > depguard-report.json
```

GitLab CI:

```yaml
depguard-audit:
  script:
    - depguard audit --path . --json > depguard-report.json
  artifacts:
    when: always
    paths: [depguard-report.json]
```

These steps assume `depguard` is already installed on the runner (see [Installation](#installation)).

## Privacy

- No telemetry and no accounts.
- Offline mode creates no network connections.
- Online mode contacts only the registry you configure, for the package you name.
- Registry tokens come from `DEPGUARD_REGISTRY_TOKEN`, stay in memory and are never logged or written to reports.
- The local cache holds package metadata and artifacts, not credentials.

## Limitations

- Static analysis cannot prove that a package is malicious or safe; patterns produce indicators.
- Only npm is supported in 1.0.0. pip, Cargo and Maven are future work.
- Lockfile versions 1, 2 and 3 are supported; others fail safely.
- No signature or provenance verification (Sigstore, attestations).
- Lifecycle scripts are not executed by default; packages that need them require review and `--allow-scripts`.
- `audit` reads the lockfile and installed manifests; it does not re-download artifacts.
- The typosquat target list is curated and bundled, not based on live download statistics.
- A compromised registry can still serve malicious content that matches its own integrity hash.
- Installation relies on npm for resolution; depguard verifies the primary artifact, not every transitive tarball.
- Linux only. Windows and macOS are not supported.

Archive limits: 256 MB per archive, 32 MB per file, 20,000 entries, depth 32.

## Supported platforms

| Platform | Status |
| --- | --- |
| Debian stable (amd64, arm64) | Targeted |
| Kali Linux (amd64, arm64) | Targeted |
| Ubuntu LTS | Targeted |
| Linux Mint | Targeted |
| Other Debian-based distributions | Best effort |
| Windows / macOS | Not supported |

The build was tested on Linux amd64 (Go 1.27.4, npm 11.21.3). Installation tests on Debian and Kali were not run because the build sandbox was unprivileged; see [docs/QA_REPORT.md](docs/QA_REPORT.md).

## Building and testing

```bash
make deps      # download and verify Go modules
make build     # build ./depguard
make test      # unit, integration and end-to-end tests
make race      # tests with the race detector
make fuzz      # short fuzzing run
make lint      # gofmt, go vet, staticcheck / govulncheck if installed
make cross     # linux/amd64 and linux/arm64 binaries
make deb       # build the Debian package into dist/
```

The Go module path is `depguard`. If you want the module importable from your repository URL, update `go.mod` and the internal import paths first.

## Documentation

- [docs/TECHNICAL_DESIGN.md](docs/TECHNICAL_DESIGN.md) — architecture and design decisions
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — assets, adversaries, mitigations and non-goals
- [docs/QA_REPORT.md](docs/QA_REPORT.md) — what was tested, what was not
- [CHANGELOG.md](CHANGELOG.md) — release history
- `man depguard` — manual page

## Roadmap

Plans, not shipped features: Python (pip), Cargo and Maven adapters; Sigstore provenance verification; SBOM export (CycloneDX, SPDX); lockfile diffing between runs; sandbox-assisted script review.

## Contributing and security reports

Contributions are welcome; read [CONTRIBUTING.md](CONTRIBUTING.md) first and follow the [Code of Conduct](CODE_OF_CONDUCT.md). Please **do not** open a public issue for a vulnerability; follow [SECURITY.md](SECURITY.md) and report privately.

## License

Apache License 2.0 — see [LICENSE](LICENSE). The only external dependency, `golang.org/x/text`, is BSD-3-Clause and compatible.

**Created and maintained by Majid Mousavian Nezhadsadeghi.**

---

# فارسی

[English](#dependency-guard) · **فارسی**

**ابزار امنیتی زنجیرهٔ تأمین نرم‌افزار با رویکرد «حریم خصوصی اول» و «اجرای محلی»، که وابستگی‌های npm را پیش از اجرای اسکریپت‌های نصب بررسی می‌کند.**

Dependency Guard (با فرمان `depguard`) نسخهٔ دقیق بسته را مشخص می‌کند، یکپارچگی آن را تأیید می‌کند، بسته را با محدودیت‌های دفاعی استخراج می‌کند، کد و فایل‌های Manifest را **بدون اجرای هیچ چیز** تحلیل می‌کند، شواهد را با یک مدل قابل‌توضیح امتیازدهی می‌کند و سپس نصب را مجاز می‌کند، درباره‌اش هشدار می‌دهد یا آن را مسدود می‌کند.

این ابزار یک لایهٔ دفاعی تکمیلی است و جایگزین امنیت Registry، بازبینی کد یا حفاظت از Endpoint نیست.

## سازنده

**توسعه‌دهنده و نگه‌دارنده: مجید موسویان نژادصادقی.**

## قابلیت‌ها

- **دروازهٔ نصب برای npm.** بسته‌ها پیش از اجرای `npm install` بررسی می‌شوند و npm همیشه با `--ignore-scripts` اجرا می‌شود.
- **تشخیص Typosquatting.** فاصلهٔ Levenshtein و Damerau-Levenshtein، شباهت Jaro-Winkler، شباهت توکنی، نگاشت نویسه‌های مشابه یونیکد و جایگزینی‌های Leetspeak، با پشتیبانی از بسته‌های Scoped (۲۲۶ بستهٔ محبوب در فهرست همراه ابزار).
- **تحلیل Manifest.** فایل‌های `package.json` و `package-lock.json` (نسخه‌های ۱، ۲ و ۳ Lockfile)، شامل اسکریپت‌های `preinstall`، `install`، `postinstall` و `prepare`.
- **تحلیل ایستا بدون اجرای کد.** ۲۱ قاعدهٔ قابل‌توضیح برای اجرای Shell، دانلود Payload از راه دور، ارزیابی پویای کد، Obfuscation، دسترسی به اعتبارنامه‌ها، Persistence و دستورهای مخرب.
- **تأیید یکپارچگی.** بررسی SRI با SHA-512، SHA-384، SHA-256 و SHA-1، و یک مخزن محلی که ظاهرشدن یک نسخهٔ یکسان با Hash متفاوت را تشخیص می‌دهد.
- **تحلیل گراف وابستگی.** نسخه‌های تکراری، نبود اطلاعات Integrity، منابع ناامن یا غیر Registry، اسکریپت‌های نصب و وابستگی‌های حل‌نشده.
- **موتور ریسک قابل‌توضیح.** امتیازدهی وزنی از ۰ تا ۱۰۰ با تصمیم‌های `ALLOW` / `WARN` / `BLOCK` و دلیل مکتوب برای هر تصمیم.
- **آفلاین به‌صورت پیش‌فرض.** بدون درخواست شبکه و بدون Telemetry. حالت اختیاری `--online` فقط با Registryی که خودتان تنظیم کرده‌اید ارتباط می‌گیرد.
- **مناسب CI.** خروجی JSON، کدهای خروج مستند، غیرفعال‌شدن رنگ در خروجی غیر ترمینال، مدیریت Timeout و سیگنال‌ها.
- **آمادهٔ Debian.** Man Page، تکمیل خودکار Bash و بسته‌بندی Debian برای Debian، Kali Linux، Ubuntu و Linux Mint.

## نحوهٔ کار

```text
درخواست نصب
      |
      v
۱. تجزیهٔ مشخصات بسته و اعتبارسنجی نام
۲. تعیین نسخهٔ دقیق + آدرس Tarball + مقدار Integrity
۳. دریافت بسته در یک محیط موقت (Staging)
۴. تأیید Hash بسته در برابر رکورد Registry
۵. استخراج با محدودیت Path Traversal، Symlink، حجم و عمق
۶. خواندن package.json و تحلیل اسکریپت‌های Lifecycle
۷. تحلیل ایستای فایل‌های بسته (بدون اجرا)
۸. تحلیل گراف وابستگی و شباهت نام
۹. امتیازدهی شواهد و اعمال سیاست (ALLOW / WARN / BLOCK)
۱۰. نصب با npm --ignore-scripts، یا توقف
```

اصول امنیتی:

1. **امنیت مقدم بر راحتی.** اسکریپت‌های Lifecycle به‌صورت پیش‌فرض هرگز اجرا نمی‌شوند.
2. **شواهد مقدم بر ادعا.** هر تصمیم، یافته‌هایی را که به آن رسیده فهرست می‌کند.
3. **نبود شواهد، اثبات امنیت نیست.** یک اسکن تمیز عدم‌قطعیت را کم می‌کند، اما بی‌خطر بودن بسته را ثابت نمی‌کند.
4. **محلی بودن.** تحلیل روی ماشین خودتان انجام می‌شود.
5. **شکست امن (Fail-Safe).** Lockfile پشتیبانی‌نشده، آرشیو ناامن، ناسازگاری Integrity و Metadata خراب، فرایند را متوقف می‌کنند.

## نصب

پیش‌نیاز: Linux (معماری amd64 یا arm64). Node.js همراه با npm نسخهٔ ۷ به بالا فقط برای `depguard install` لازم است.

### روش ۱: باینری آمادهٔ انتشار

آرشیو مناسب معماری خود و فایل `SHA256SUMS` را از صفحهٔ **Releases** مخزن دریافت کنید، سپس بررسی و نصب کنید:

```bash
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf depguard_1.0.0_linux_amd64.tar.gz     # روی ARM از linux_arm64 استفاده کنید
cd depguard_1.0.0_linux_amd64
sudo install -m 0755 depguard /usr/local/bin/depguard
depguard version
```

نصب اختیاری Man Page:

```bash
sudo install -d /usr/local/share/man/man1
sudo install -m 0644 man/depguard.1 /usr/local/share/man/man1/depguard.1
```

### روش ۲: بستهٔ Debian

```bash
sudo apt install ./depguard_1.0.0_amd64.deb     # یا ..._arm64.deb
depguard version
```

این بسته فایل `/usr/bin/depguard`، Man Page، مستندات در `/usr/share/doc/depguard` و تکمیل خودکار Bash را نصب می‌کند.

### روش ۳: ساخت از سورس

پیش‌نیازها: Go نسخهٔ ۱.۲۷ یا جدیدتر، GNU make و git.

```bash
git clone https://github.com/majid-mousavian/dependency-guard.git
cd dependency-guard
make build
sudo make install          # به‌طور پیش‌فرض در /usr/local نصب می‌شود
```

## نصب روی Kali Linux

Dependency Guard برای Kali Linux (نسخهٔ Rolling) روی هر دو معماری **amd64** و **arm64** (مثلاً Raspberry Pi یا ماشین‌های مجازی ARM) هدف‌گذاری شده است. باینری آن Static است، به systemd وابسته نیست و برای اجرا به Root نیاز ندارد.

> **توجه:** Dependency Guard **جزو مخازن رسمی Kali نیست.** مراحل زیر آن را از روی فایل انتشار نصب می‌کنند. آزمون نصب روی یک سیستم Kali واقعی هنوز انجام نشده است؛ به [docs/QA_REPORT.md](docs/QA_REPORT.md) مراجعه کنید.

**۱. معماری سیستم را بررسی کنید**

```bash
dpkg --print-architecture      # amd64 یا arm64 چاپ می‌شود
```

**۲. فایل `.deb` مناسب و `SHA256SUMS` را** از صفحهٔ Releases دریافت و بررسی کنید:

```bash
sha256sum -c --ignore-missing SHA256SUMS
```

**۳. نصب**

```bash
sudo apt install ./depguard_1.0.0_amd64.deb     # یا ./depguard_1.0.0_arm64.deb
depguard version
man depguard
```

**۴. نصب npm** (فقط برای `depguard install` لازم است؛ `scan` و `audit` به آن نیاز ندارند):

```bash
sudo apt install npm
```

**حذف:** `sudo apt remove depguard`

**فایل `.deb` ندارید؟** از آرشیو انتشار (روش ۱ بالا) استفاده کنید یا از سورس بسازید. اگر روی Kali از سورس می‌سازید، `go version` را بررسی کنید: اگر قدیمی‌تر از ۱.۲۷ بود، پیش از `make build` یک Go جدیدتر را از <https://go.dev/dl/> نصب کنید.

## شروع سریع

```bash
# بررسی یک بسته بدون اجرای آن (آفلاین در صورت وجود کش)
depguard scan lodash

# بررسی با اجازهٔ دسترسی به Registry
depguard scan lodash --online

# تحلیل و سپس نصب با اسکریپت‌های Lifecycle غیرفعال
depguard install lodash@4.17.21 --online

# فقط تحلیل، بدون نصب
depguard install lodash --online --dry-run

# بررسی Lockfile پروژهٔ جاری
depguard audit

# بازبینی یک بستهٔ کش‌شده و نمایش دلایل تصمیم
depguard explain lodash

# خروجی قابل پردازش توسط ماشین
depguard audit --json
```

نمونه خروجی (کوتاه‌شده):

```text
Dependency Guard 1.0.0
Package     demo@1.0.0
Mode        online
Integrity   verified
Decision    BLOCK
Risk        100/100 (critical)

Findings
  [critical] lifecycle curl-pipe-shell
      Remote script piped into a shell
      evidence: package.json:scripts.postinstall:1

Reasons
  - a lifecycle script contains a critical-severity indicator
  - risk score 100/100 reaches the block threshold 70
```

## فرمان‌ها، گزینه‌ها و کدهای خروج

| فرمان | توضیح |
| --- | --- |
| `depguard scan <package>` | تحلیل یک بسته بدون اجرای کد آن. |
| `depguard install <package>` | ابتدا تحلیل، سپس نصب کنترل‌شده. |
| `depguard audit` | بررسی درخت وابستگی یک پروژه. |
| `depguard explain <package>` | بازبینی یک بستهٔ کش‌شده و نمایش دلایل. |
| `depguard version` | نمایش نسخه، Commit، تاریخ ساخت و اطلاعات محیط اجرا. |
| `depguard help` | نمایش راهنمای فرمان‌ها. |

| گزینه | مربوط به | توضیح |
| --- | --- | --- |
| `--online` | scan، install، audit | اجازهٔ ارسال درخواست به Registry (پیش‌فرض آفلاین است). |
| `--strict` | scan، install، audit | استفاده از آستانه‌های سخت‌گیرانه‌تر. |
| `--json` | همه | چاپ خروجی JSON به‌جای متن. |
| `--no-color` | همه | غیرفعال‌کردن رنگ. |
| `--config <file>` | همه | بارگذاری فایل پیکربندی. |
| `--registry <url>` | scan، install، audit | جایگزینی Registry پیش‌فرض npm. |
| `--timeout <sec>` | همه | مهلت درخواست‌های Registry و فرمان‌های npm. |
| `--path <dir>` | audit | پوشهٔ پروژه برای بررسی. |
| `--allow-scripts` | install | اجرای اسکریپت‌های Lifecycle تأییدشده پس از بازبینی. |
| `--dry-run` | install | تحلیل بدون نصب. |

| کد خروج | معنا |
| --- | --- |
| 0 | موفق؛ بسته مجاز است. |
| 1 | پایان با هشدار. |
| 2 | مسدود شده توسط سیاست. |
| 3 | خطای استفاده یا اجرا. |
| 130 | وقفه (Ctrl+C). |

## پیکربندی

پیکربندی اختیاری است. یک فایل JSON می‌تواند مقادیر پیش‌فرض داخلی را بازنویسی کند:

```json
{
  "registry": "https://registry.npmjs.org",
  "timeout_seconds": 30,
  "weights": {
    "typosquat": 25,
    "scripts": 15,
    "static": 25,
    "publisher": 10,
    "version_anomaly": 5,
    "integrity": 15,
    "dependency": 5
  },
  "policy": {
    "warn_threshold": 40,
    "block_threshold": 70,
    "strict_warn_threshold": 25,
    "strict_block_threshold": 55,
    "allow_list": [],
    "block_list": [],
    "allowed_script_packages": []
  }
}
```

```bash
depguard scan lodash --config ./depguard.json
```

وزن‌ها سهم نسبی هر دسته در امتیاز ۰ تا ۱۰۰ هستند و **احتمال** نیستند. آستانه‌ها باید شرط `warn < block` را داشته باشند. برای Registry خصوصی مقدار `registry` را تنظیم کنید و توکن را در متغیر محیطی `DEPGUARD_REGISTRY_TOKEN` بدهید؛ این توکن فقط به میزبان Registry ارسال می‌شود و هرگز به CDN مربوط به Tarball نمی‌رود.

## حالت آفلاین و آنلاین

**حالت پیش‌فرض آفلاین است.** هیچ درخواست شبکه‌ای ارسال نمی‌شود و چیزی به سرور هیچ شرکتی فرستاده نمی‌شود. Metadata و بسته‌های تأییدشده در `~/.cache/depguard` ذخیره و دوباره استفاده می‌شوند؛ پس بسته‌ای که یک‌بار با `--online` اسکن شده بعداً به‌صورت آفلاین هم قابل تحلیل است. اگر چیزی در کش نباشد، `scan` به‌جای آنلاین‌شدن پنهانی با یک پیام روشن شکست می‌خورد.

**تحلیل و نصب دو مفهوم متفاوت‌اند.** تحلیل می‌تواند کاملاً آفلاین باشد. `depguard install` بدون `--online` گزینه‌های `--offline --prefer-offline` را به npm می‌دهد؛ بنابراین فقط وقتی موفق است که npm بتواند درخواست را از کش خودش تأمین کند.

با `--online`، درخواست‌ها مستقیماً به Registry پیکربندی‌شده می‌روند (بدون سرویس واسط). فقط Metadata و خود بسته درخواست می‌شود. Metadata به مدت ۲۴ ساعت کش می‌شود و در خروجی `Mode: online` گزارش می‌شود.

## ارزیابی ریسک

| دسته | وزن پیش‌فرض | شواهد |
| --- | --- | --- |
| شباهت نام | 25 | امتیاز Typosquat در برابر بسته‌های محبوب. |
| اسکریپت‌های Lifecycle | 15 | اسکریپت‌های زمان نصب و یافته‌های آن‌ها. |
| تحلیل ایستا | 25 | بالاترین شدت یافته‌شده در فایل‌های بسته. |
| ناشر | 10 | تعداد Maintainer، وجود Repository، سن حساب (فقط آنلاین). |
| ناهنجاری نسخه | 5 | نسخهٔ Deprecated، انتشار کمتر از ۷ روز پیش. |
| یکپارچگی | 15 | بستهٔ تأییدشده، اعلام‌شده، ناموجود، ناسازگار یا تأییدنشده. |
| گراف وابستگی | 5 | یافته‌های ساختاری در Lockfile. |

قواعد سخت‌گیرانه بر امتیاز اولویت دارند: ناسازگاری Integrity، یافتهٔ ایستای Critical، یافتهٔ Critical در اسکریپت Lifecycle و بستهٔ موجود در Block List **همیشه مسدود می‌کنند.** شباهت نام به‌تنهایی هرگز مسدود نمی‌کند و فقط می‌تواند به هشدار ارتقا یابد.

امتیاز، ابزاری برای اولویت‌بندی ترتیبی است و احتمال کالیبره‌شده نیست.

## قواعد تشخیص

یافته‌ها «نشانه» هستند، نه «اثبات». هر یافته شناسهٔ قاعده، شدت (`critical`، `high`، `medium`، `low`، `info`)، فایل، شمارهٔ خط و یک Snippet دارد. خانواده‌های قواعد: اسکریپت راه دور که مستقیم به Shell داده می‌شود، دانلود فایل اجرایی از آدرس راه دور، استفاده از `eval` و `Function`، ارزیابی Payload رمزشده، اجرای Child Process، توابع PowerShell، Obfuscation، متغیرهای محیطی نزدیک به فراخوانی شبکه، دسترسی به کلید SSH و فایل‌های حساس، استفاده از شبکه یا Shell در اسکریپت‌های Lifecycle، نشانه‌های استخراج ارز دیجیتال، دستورهای مخرب فایل‌سیستم، و تغییر مجوز یا Persistence روی مسیرهای سیستمی.

## استفاده در CI

هر کد خروج غیرصفر یک مرحلهٔ CI را شکست می‌دهد: `1` یعنی هشدار و `2` یعنی مسدود.

GitHub Actions:

```yaml
- name: Audit dependencies
  run: depguard audit --path . --json > depguard-report.json
```

GitLab CI:

```yaml
depguard-audit:
  script:
    - depguard audit --path . --json > depguard-report.json
  artifacts:
    when: always
    paths: [depguard-report.json]
```

این مراحل فرض می‌کنند `depguard` روی Runner از قبل نصب شده است (بخش [نصب](#نصب)).

## حریم خصوصی

- بدون Telemetry و بدون حساب کاربری.
- حالت آفلاین هیچ اتصال شبکه‌ای ایجاد نمی‌کند.
- حالت آنلاین فقط با Registry پیکربندی‌شده و فقط برای بسته‌ای که نام برده‌اید ارتباط می‌گیرد.
- توکن‌های Registry از `DEPGUARD_REGISTRY_TOKEN` خوانده می‌شوند، در حافظه می‌مانند و هرگز Log یا در گزارش‌ها نوشته نمی‌شوند.
- کش محلی فقط Metadata و بسته‌ها را نگه می‌دارد، نه اعتبارنامه‌ها را.

## محدودیت‌ها

- تحلیل ایستا نمی‌تواند مخرب‌بودن یا امن‌بودن یک بسته را اثبات کند؛ الگوها فقط نشانه تولید می‌کنند.
- در نسخهٔ ۱.۰.۰ فقط npm پشتیبانی می‌شود. pip، Cargo و Maven کار آینده‌اند.
- Lockfileهای نسخهٔ ۱، ۲ و ۳ پشتیبانی می‌شوند؛ بقیه به‌صورت امن شکست می‌خورند.
- تأیید امضا یا Provenance (Sigstore و Attestation) انجام نمی‌شود.
- اسکریپت‌های Lifecycle به‌صورت پیش‌فرض اجرا نمی‌شوند؛ بسته‌هایی که به آن‌ها نیاز دارند باید بازبینی شوند و از `--allow-scripts` استفاده کنند.
- `audit` فقط Lockfile و Manifestهای نصب‌شده را می‌خواند و بسته‌ها را دوباره دریافت نمی‌کند.
- فهرست اهداف Typosquat منتخب و همراه ابزار است و بر آمار دانلود زنده تکیه ندارد.
- یک Registry نفوذ‌شده همچنان می‌تواند محتوای مخربی را که با Hash خودش می‌خواند ارائه دهد.
- نصب برای تعیین وابستگی‌ها به npm متکی است؛ depguard بستهٔ اصلی را تأیید می‌کند، نه همهٔ Tarballهای وابستگی‌های غیرمستقیم.
- فقط Linux. Windows و macOS پشتیبانی نمی‌شوند.

محدودیت‌های آرشیو: ۲۵۶ مگابایت برای هر آرشیو، ۳۲ مگابایت برای هر فایل، ۲۰٬۰۰۰ مدخل و عمق ۳۲.

## پلتفرم‌های پشتیبانی‌شده

| پلتفرم | وضعیت |
| --- | --- |
| Debian Stable (amd64، arm64) | هدف‌گذاری‌شده |
| Kali Linux (amd64، arm64) | هدف‌گذاری‌شده |
| Ubuntu LTS | هدف‌گذاری‌شده |
| Linux Mint | هدف‌گذاری‌شده |
| سایر توزیع‌های مبتنی بر Debian | تلاش‌شده (Best effort) |
| Windows / macOS | پشتیبانی نمی‌شود |

ابزار روی Linux amd64 (با Go 1.27.4 و npm 11.21.3) آزمایش شده است. آزمون نصب روی Debian و Kali اجرا نشده، چون محیط ساخت بدون دسترسی Root بود؛ به [docs/QA_REPORT.md](docs/QA_REPORT.md) نگاه کنید.

## ساخت و تست

```bash
make deps      # دریافت و راستی‌آزمایی ماژول‌های Go
make build     # ساخت ./depguard
make test      # تست‌های Unit، Integration و End-to-End
make race      # تست‌ها با Race Detector
make fuzz      # اجرای کوتاه Fuzzing
make lint      # gofmt، go vet و در صورت نصب‌بودن staticcheck / govulncheck
make cross     # باینری‌های linux/amd64 و linux/arm64
make deb       # ساخت بستهٔ Debian در dist/
```

مسیر ماژول Go برابر `depguard` است. اگر می‌خواهید ماژول با آدرس مخزن شما قابل Import باشد، ابتدا `go.mod` و مسیرهای Import داخلی را به‌روزرسانی کنید.

## مستندات

- [docs/TECHNICAL_DESIGN.md](docs/TECHNICAL_DESIGN.md) — معماری و تصمیم‌های طراحی
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — دارایی‌ها، مهاجمان، اقدامات کاهشی و هدف‌های خارج از دامنه
- [docs/QA_REPORT.md](docs/QA_REPORT.md) — آنچه آزمایش شد و آنچه نشد
- [CHANGELOG.md](CHANGELOG.md) — تاریخچهٔ انتشارها
- `man depguard` — راهنمای فرمان

## نقشهٔ راه

برنامه‌های آینده، نه قابلیت‌های عرضه‌شده: آداپتورهای Python (pip)، Cargo و Maven؛ تأیید Provenance با Sigstore؛ خروجی SBOM (‏CycloneDX و SPDX)؛ مقایسهٔ Lockfile بین اجراها؛ بازبینی اسکریپت با کمک Sandbox.

## مشارکت و گزارش مشکل امنیتی

مشارکت شما خوش‌آمد است؛ ابتدا [CONTRIBUTING.md](CONTRIBUTING.md) را بخوانید و [آیین‌نامه رفتاری](CODE_OF_CONDUCT.md) را رعایت کنید. برای آسیب‌پذیری امنیتی **Issue عمومی باز نکنید**؛ طبق [SECURITY.md](SECURITY.md) به‌صورت خصوصی گزارش دهید.

## مجوز

Apache License 2.0 — متن کامل در [LICENSE](LICENSE). تنها وابستگی خارجی، `golang.org/x/text`، تحت BSD-3-Clause و سازگار است.

**توسعه‌دهنده و نگه‌دارنده: مجید موسویان نژادصادقی.**
