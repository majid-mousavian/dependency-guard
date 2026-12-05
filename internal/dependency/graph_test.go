// Author: Majid Mousavian Nezhadsadeghi
package dependency

import (
	"testing"

	"depguard/internal/npm"
)

func lockWithV2(t *testing.T, body string) *npm.Lockfile {
	t.Helper()
	l, err := npm.ParseLockfile([]byte(body))
	if err != nil {
		t.Fatalf("parse lockfile: %v", err)
	}
	return l
}

func TestAnalyzeDuplicatesAndAnomalies(t *testing.T) {
	body := `{
		"name": "demo",
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "demo", "version": "1.0.0"},
			"node_modules/lodash": {"version": "4.17.21", "integrity": "sha512-a"},
			"node_modules/demo/node_modules/lodash": {"version": "3.10.1"},
			"node_modules/insecure": {"version": "1.0.0", "resolved": "http://evil.test/x.tgz", "integrity": "sha512-b", "hasInstallScript": true},
			"node_modules/gitdep": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/x/y.git"}
		}
	}`
	g := FromLockfile(lockWithV2(t, body))
	findings := g.Analyze()
	categories := map[string]int{}
	for _, f := range findings {
		categories[f.Category]++
	}
	for _, want := range []string{"duplicate-version", "missing-integrity", "insecure-resolved", "install-script", "non-registry-source"} {
		if categories[want] == 0 {
			t.Fatalf("missing category %s in %+v", want, findings)
		}
	}
}

func TestAnalyzeUnresolvedDependency(t *testing.T) {
	body := `{
		"name": "demo",
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "demo", "version": "1.0.0", "dependencies": {"ghost": "1.0.0"}}
		}
	}`
	g := FromLockfile(lockWithV2(t, body))
	findings := g.Analyze()
	found := false
	for _, f := range findings {
		if f.Category == "unresolved-dependency" && f.Package == "ghost" {
			found = true
		}
	}
	if !found {
		t.Fatalf("unresolved dependency not reported: %+v", findings)
	}
}

func TestAnalyzeEmpty(t *testing.T) {
	g := FromLockfile(lockWithV2(t, `{"lockfileVersion":3,"packages":{}}`))
	if findings := g.Analyze(); len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

func TestFlattenV1Nested(t *testing.T) {
	body := `{
		"name": "demo",
		"lockfileVersion": 1,
		"dependencies": {
			"a": {"version": "1.0.0", "integrity": "sha512-x", "dependencies": {"b": {"version": "2.0.0", "integrity": "sha512-y"}}}
		}
	}`
	g := FromLockfile(lockWithV2(t, body))
	if len(g.Entries) != 2 {
		t.Fatalf("entries = %+v", g.Entries)
	}
	if g.Entries["a@1.0.0"].Integrity != "sha512-x" {
		t.Fatalf("entry = %+v", g.Entries["a@1.0.0"])
	}
}
