# Typosquat target list

The list of popular packages used for name similarity analysis is embedded in
the `depguard` binary.

Canonical file: `internal/typosquat/data/popular-packages.json`

Each entry has a `name` and a `tier`:

- `high`: very widely installed packages; a close match is a stronger signal.
- `medium`: well-known packages.
- `low`: known packages with a smaller audience.

The list is curated, not derived from live download statistics. It intentionally
contains no download numbers, because those would be stale or invented.

## Editing the list

1. Add one JSON object per package, sorted by tier then name.
2. Use the exact npm package name, including the scope for scoped packages.
3. Run `go test ./internal/typosquat/` — the test suite validates the file and
   checks that unrelated names are not flagged.
4. Do not add packages that do not exist.
