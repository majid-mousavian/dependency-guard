// Author: Majid Mousavian Nezhadsadeghi
package resolver

import (
	"errors"
	"testing"
	"time"

	"depguard/internal/npm"
)

func packument() *npm.Packument {
	versions := map[string]npm.VersionMetadata{}
	for _, v := range []string{"1.0.0", "1.2.3", "2.0.0", "2.1.0-alpha.1"} {
		versions[v] = npm.VersionMetadata{
			Name: "demo", Version: v,
			Dist: npm.Dist{Tarball: "https://registry.test/demo/" + v + ".tgz", Integrity: "sha512-" + v},
		}
	}
	return &npm.Packument{
		Name: "demo", DistTags: map[string]string{"latest": "2.0.0"},
		Versions: versions, Time: map[string]string{"1.2.3": time.Now().UTC().Format(time.RFC3339)},
	}
}

func TestResolveRanges(t *testing.T) {
	cases := map[string]string{
		"":               "2.0.0",
		"latest":         "2.0.0",
		"*":              "2.0.0",
		"1.2.3":          "1.2.3",
		"^1.0.0":         "1.2.3",
		"~1.2.0":         "1.2.3",
		">=2.0.0":        "2.0.0",
		"<2.0.0":         "1.2.3",
		"1.x":            "1.2.3",
		"1.2.x":          "1.2.3",
		"^2.0.0":         "2.0.0",
		"2.0.0 || 1.0.0": "2.0.0",
	}
	for rng, want := range cases {
		res, err := FromPackument(packument(), "demo", rng)
		if err != nil {
			t.Fatalf("%q: %v", rng, err)
		}
		if res.Version != want {
			t.Fatalf("%q resolved %q, want %q", rng, res.Version, want)
		}
	}
}

func TestResolveNoMatch(t *testing.T) {
	_, err := FromPackument(packument(), "demo", "^9.0.0")
	if !errors.Is(err, ErrNoVersion) {
		t.Fatalf("expected ErrNoVersion, got %v", err)
	}
}

func TestResolveMissingIntegrity(t *testing.T) {
	p := packument()
	meta := p.Versions["1.0.0"]
	meta.Dist.Integrity = ""
	p.Versions["1.0.0"] = meta
	_, err := FromPackument(p, "demo", "1.0.0")
	if !errors.Is(err, ErrNoIntegrity) {
		t.Fatalf("expected ErrNoIntegrity, got %v", err)
	}
}

func TestResolveMissingTarball(t *testing.T) {
	p := packument()
	meta := p.Versions["1.0.0"]
	meta.Dist.Tarball = ""
	p.Versions["1.0.0"] = meta
	_, err := FromPackument(p, "demo", "1.0.0")
	if !errors.Is(err, ErrNoTarball) {
		t.Fatalf("expected ErrNoTarball, got %v", err)
	}
}

func TestResolveNameMismatch(t *testing.T) {
	p := packument()
	p.Name = "other"
	if _, err := FromPackument(p, "demo", "1.0.0"); err == nil {
		t.Fatal("expected a name mismatch error")
	}
}

func TestSemverOrdering(t *testing.T) {
	ordered := []string{"1.0.0-alpha", "1.0.0-beta", "1.0.0", "1.0.1", "1.1.0", "2.0.0"}
	for i := 1; i < len(ordered); i++ {
		a, errA := parseSemver(ordered[i-1])
		b, errB := parseSemver(ordered[i])
		if errA != nil || errB != nil {
			t.Fatalf("parse: %v %v", errA, errB)
		}
		if a.compare(b) >= 0 {
			t.Fatalf("%s should be lower than %s", ordered[i-1], ordered[i])
		}
	}
}

func TestSatisfiesEdgeCases(t *testing.T) {
	if !satisfies("1.2.3", "^1.0.0") {
		t.Fatal("^1.0.0 should match 1.2.3")
	}
	if satisfies("2.0.0", "^1.0.0") {
		t.Fatal("^1.0.0 must not match 2.0.0")
	}
	if !satisfies("0.2.5", "^0.2.3") {
		t.Fatal("^0.2.3 should match 0.2.5")
	}
	if satisfies("0.3.0", "^0.2.3") {
		t.Fatal("^0.2.3 must not match 0.3.0")
	}
	if !satisfies("1.5.0", ">=1.0.0 <2.0.0") {
		t.Fatal("range with two constraints failed")
	}
}
