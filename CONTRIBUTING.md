# Contributing

Thank you for considering a contribution to Dependency Guard.

## Development setup

Requirements: Go 1.27 or newer, GNU make, npm 7 or newer for integration tests of the installer.

```bash
git clone https://github.com/majid-mousavian/dependency-guard.git
cd dependency-guard
make deps
make build
make test
```

## Useful commands

| Command | Purpose |
| --- | --- |
| `make build` | Build `./depguard`. |
| `make test` | Run unit, integration and e2e tests. |
| `make race` | Run tests with the race detector. |
| `make fuzz` | Run a short fuzzing session. |
| `make lint` | gofmt, go vet and staticcheck when installed. |
| `make cover` | Coverage report. |
| `make cross` | Build linux/amd64 and linux/arm64. |
| `make deb` | Build the Debian package. |

## Code style

- Run `gofmt` on every change; CI fails on unformatted code.
- Handle errors explicitly; do not swallow them.
- Keep packages focused; no package may import `internal/cli`.
- No new external dependency without a review of licence, maintenance status and necessity.
- No shell string construction from user input; use `exec.CommandContext` with argument slices.
- Add the author comment to new source files:

```go
// Author: Majid Mousavian Nezhadsadeghi
```

Do not add comments to JSON files or lockfiles where comments are invalid.

## Tests

Every change must keep the test suite green:

```bash
make test
make race
```

New behaviour needs a test. Security-relevant changes need a regression test that fails without the fix. Bug fixes should include a test that reproduces the bug.

Fuzz targets live next to the parsers they protect. Run them when changing parsers or archive handling:

```bash
go test ./internal/npm/ -fuzz FuzzParseManifest -fuzztime 30s
```

## Commit and pull request guidelines

- Use a short imperative commit subject.
- Reference the issue in the body when applicable.
- Keep pull requests focused; one logical change per request.
- Fill in the pull request template: what changed, why, how it was tested.
- Do not commit secrets, tokens, caches or build artifacts.

## Review criteria

A reviewer checks:

1. Correctness and error handling.
2. Security impact and regression coverage.
3. Documentation updates for user-visible changes.
4. Test results, including race and fuzz runs for sensitive code.
5. Licence compatibility of any new dependency.

## Reporting security issues

Do not open a public pull request or issue for a vulnerability. Follow [SECURITY.md](SECURITY.md).

## Licence

By contributing you agree that your contributions are licensed under the Apache License 2.0.
