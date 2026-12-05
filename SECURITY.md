# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |
| older | No |

## Reporting a vulnerability

Please do not open a public issue for a security problem.

1. Use GitHub private vulnerability reporting on the GitHub repository, or
2. on GitLab, open a **confidential** issue (tick "This issue is confidential"), or
3. contact the maintainer privately through the channel listed in the repository profile.

Include:

- A description of the issue.
- The affected version and command.
- Reproduction steps or a proof of concept.
- The impact you believe it has.

You will receive an acknowledgement within 72 hours and an estimate of the fix timeline. If a fix is warranted, it will be released in a patch version and credited in `CHANGELOG.md` unless you prefer otherwise.

## Scope

Security issues in scope:

- Bypass of the installation gate.
- Execution of package code during analysis.
- Path traversal or archive escape.
- Token or credential leakage.
- Crash or resource exhaustion caused by a malicious package.
- Incorrect integrity verification.

Out of scope:

- A malicious package that depguard does not detect but that is also not executed (documented limitation).
- Vulnerabilities in npm itself.
- Social engineering.

## Design guarantees

- Offline mode makes no network requests.
- Package contents are never executed during analysis.
- npm is invoked without a shell and with `--ignore-scripts`.
- Integrity mismatch and critical findings always block.
