# Author: Majid Mousavian Nezhadsadeghi

# Test layout

Dependency Guard uses several test layers. Most of them live next to the code
they protect (`*_test.go` in each package).

| Path | Purpose |
| --- | --- |
| `tests/e2e/` | Builds the real binary and runs the CLI end to end with exit codes. |
| `tests/fixtures/` | Reserved for static fixture files; current fixtures are generated in code by `internal/testutil`. |
| `tests/integration/` | Reserved for cross-module integration assets; module integration tests live in `internal/scan` and `internal/enforcement`. |
| `tests/regression/` | Reserved for long-running regression suites. |

## Shared helpers

`internal/testutil` provides:

- A fake npm registry (`httptest.Server`) that serves packuments and tarballs.
- In-memory npm tarball construction.
- A fake `npm` executable that records its arguments.

## Running

```bash
make test
make race
make fuzz
```

The end-to-end suite builds the binary once in `TestMain`; it requires the Go
toolchain and does not need network access.
