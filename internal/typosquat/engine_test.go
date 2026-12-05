// Author: Majid Mousavian Nezhadsadeghi
package typosquat

import (
	"strings"
	"testing"
)

func testEngine(t *testing.T) *Engine {
	t.Helper()
	return NewEngine([]Target{
		{Name: "lodash", Tier: "high"},
		{Name: "react-dom", Tier: "high"},
		{Name: "express", Tier: "high"},
	})
}

func TestAnalyzeTyposquat(t *testing.T) {
	e := testEngine(t)
	cases := []struct {
		name   string
		target string
		min    float64
	}{
		{"lodahs", "lodash", 74},
		{"lodasch", "lodash", 55},
		{"react-dim", "react-dom", 70},
		{"expres", "express", 60},
		{"1odash", "lodash", 60},
	}
	for _, tc := range cases {
		matches := e.Analyze(tc.name)
		found := false
		for _, m := range matches {
			if m.Target == tc.target && m.Score >= tc.min {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: expected %s >= %.0f, got %+v", tc.name, tc.target, tc.min, matches)
		}
	}
}

func TestAnalyzeNoFalsePositiveOnExact(t *testing.T) {
	e := testEngine(t)
	if matches := e.Analyze("lodash"); len(matches) != 0 {
		t.Fatalf("exact name produced matches: %+v", matches)
	}
	if matches := e.Analyze("express"); len(matches) != 0 {
		t.Fatalf("exact name produced matches: %+v", matches)
	}
}

func TestAnalyzeUnrelated(t *testing.T) {
	e := testEngine(t)
	for _, name := range []string{"left-pad", "mkdirp", "chalk"} {
		for _, m := range e.Analyze(name) {
			if m.Score >= MinScore {
				t.Fatalf("%s flagged as %s with %.0f", name, m.Target, m.Score)
			}
		}
	}
}

func TestAnalyzeHomograph(t *testing.T) {
	e := testEngine(t)
	// Cyrillic "o" in place of the Latin "o".
	matches := e.Analyze("lоdash")
	if len(matches) == 0 {
		t.Fatal("homograph was not detected")
	}
	if matches[0].Score != 100 || !matches[0].Confusable {
		t.Fatalf("unexpected match: %+v", matches[0])
	}
}

func TestAnalyzeScopeImpersonation(t *testing.T) {
	e := testEngine(t)
	matches := e.Analyze("@evil/lodash")
	if len(matches) == 0 || matches[0].Score != 100 {
		t.Fatalf("scope impersonation not detected: %+v", matches)
	}
	if matches := e.Analyze("@types/lodash"); len(matches) != 0 {
		t.Fatalf("known safe scope flagged: %+v", matches)
	}
}

func TestNormalizeName(t *testing.T) {
	// Fullwidth Latin letters are folded to ASCII by NFKC.
	if got := NormalizeName("Ｌｏｄａｓｈ"); got != "lodash" {
		t.Fatalf("fullwidth normalization = %q", got)
	}
	if got := NormalizeName(" lodash "); got != "lodash" {
		t.Fatalf("trim normalization = %q", got)
	}
	// Cyrillic "a" is mapped to Latin "a".
	if got := NormalizeName("lоdash"); got != "lodash" {
		t.Fatalf("confusable normalization = %q", got)
	}
}

func TestDistances(t *testing.T) {
	if got := Levenshtein("kitten", "sitting"); got != 3 {
		t.Fatalf("levenshtein = %d", got)
	}
	if got := DamerauLevenshtein("abc", "acb"); got != 1 {
		t.Fatalf("damerau transposition = %d", got)
	}
	if got := DamerauLevenshtein("ca", "abc"); got != 3 {
		t.Fatalf("damerau = %d", got)
	}
	if got := Jaro("MARTHA", "MARHTA"); got < 0.94 || got > 0.95 {
		t.Fatalf("jaro = %f", got)
	}
	if got := JaroWinkler("MARTHA", "MARHTA"); got < 0.96 || got > 0.97 {
		t.Fatalf("jaro-winkler = %f", got)
	}
	if got := TokenSimilarity("react-dom", "react-dim"); got < 0.32 || got > 0.34 {
		t.Fatalf("token similarity = %f", got)
	}
}

func TestDefaultTargets(t *testing.T) {
	targets, err := DefaultTargets()
	if err != nil {
		t.Fatalf("default targets: %v", err)
	}
	if len(targets) < 100 {
		t.Fatalf("only %d targets", len(targets))
	}
	for _, target := range targets {
		if strings.TrimSpace(target.Name) == "" {
			t.Fatal("empty target name")
		}
		if target.Tier != "high" && target.Tier != "medium" && target.Tier != "low" {
			t.Fatalf("unexpected tier %q for %s", target.Tier, target.Name)
		}
	}
}

func FuzzNormalizeName(f *testing.F) {
	f.Add("lodash")
	f.Add("lоdash")
	f.Add("ＬＯＤＡＳＨ")
	f.Add("@scope/pkg")
	f.Fuzz(func(t *testing.T, name string) {
		_ = NormalizeName(name)
		_, _ = StripConfusables(name)
		_, _ = Deleet(name)
	})
}

func FuzzAnalyze(f *testing.F) {
	f.Add("lodash")
	f.Add("l0dash")
	f.Add("react-dom")
	f.Add("@scope/x")
	f.Fuzz(func(t *testing.T, name string) {
		e := testEngine(t)
		for _, m := range e.Analyze(name) {
			if m.Score < 0 || m.Score > 100 {
				t.Fatalf("score out of range: %f", m.Score)
			}
		}
	})
}
