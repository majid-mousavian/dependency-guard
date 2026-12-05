# Static analysis rules

The rule set is embedded in the `depguard` binary so an installed package works
without a separate data directory.

Canonical file: `internal/analyzer/rules/default-rules.json`

Each rule has:

| Field | Meaning |
| --- | --- |
| `id` | Stable identifier used in reports. |
| `title` | Short human readable title. |
| `severity` | `critical`, `high`, `medium`, `low` or `info`. |
| `scope` | `file`, `script` or `both`. |
| `pattern` | RE2 regular expression evaluated against file content. |
| `message` | One-line description of the indicator. |
| `explanation` | Why the indicator matters and how to review it. |

Rules are indicators, not proof. A match means "review this", never "this is
malware".

## Editing rules

1. Edit `internal/analyzer/rules/default-rules.json`.
2. Run `go test ./internal/analyzer/` — the loader compiles every pattern.
3. Add a positive and a negative case to `internal/analyzer/analyzer_test.go`.
4. Run `make test` and `make fuzz`.

Patterns must be RE2 compatible: no backreferences, no lookaheads or
lookbehinds.
