// Author: Majid Mousavian Nezhadsadeghi
package risk

import (
	"testing"

	"depguard/internal/analyzer"
	"depguard/internal/config"
	"depguard/internal/dependency"
	"depguard/internal/typosquat"
)

func weights() config.Weights {
	return config.Weights{Typosquat: 25, Scripts: 15, Static: 25, Publisher: 10, VersionAnomaly: 5, Integrity: 15, Dependency: 5}
}

func TestAssessZero(t *testing.T) {
	got := Assess(Input{Package: "a", Version: "1.0.0", IntegrityState: IntegrityVerified}, weights())
	if got.Score != 0 || got.Level != "low" {
		t.Fatalf("assessment = %+v", got)
	}
	if len(got.Reasons) != 0 {
		t.Fatalf("reasons = %v", got.Reasons)
	}
}

func TestAssessIntegrityMismatch(t *testing.T) {
	got := Assess(Input{Package: "a", Version: "1.0.0", IntegrityState: IntegrityMismatch}, weights())
	if got.Score < 14.9 || got.Score > 15.1 {
		t.Fatalf("mismatch score = %f", got.Score)
	}
	if got.Level != "low" {
		t.Fatalf("level = %q", got.Level)
	}
}

func TestAssessStaticCritical(t *testing.T) {
	got := Assess(Input{
		Package: "a", Version: "1.0.0", IntegrityState: IntegrityVerified,
		StaticFindings: []analyzer.Finding{{Severity: analyzer.SeverityCritical}},
	}, weights())
	if got.Score < 24.9 || got.Score > 25.1 {
		t.Fatalf("critical static score = %f", got.Score)
	}
}

func TestAssessScripts(t *testing.T) {
	got := Assess(Input{
		Package: "a", Version: "1.0.0", IntegrityState: IntegrityVerified,
		LifecycleScripts: map[string]string{"postinstall": "node x.js"},
		ScriptFindings:   []analyzer.Finding{{Severity: analyzer.SeverityHigh}},
	}, weights())
	if got.Score < 10.4 || got.Score > 10.6 {
		t.Fatalf("script score = %f", got.Score)
	}
}

func TestAssessClampsAtHundred(t *testing.T) {
	got := Assess(Input{
		Package: "a", Version: "1.0.0", IntegrityState: IntegrityMismatch,
		TyposquatMatches:   []typosquat.Match{{Score: 100, Tier: "high"}},
		LifecycleScripts:   map[string]string{"install": "x"},
		ScriptFindings:     []analyzer.Finding{{Severity: analyzer.SeverityCritical}},
		StaticFindings:     []analyzer.Finding{{Severity: analyzer.SeverityCritical}},
		DependencyFindings: []dependency.Finding{{Severity: analyzer.SeverityHigh}},
	}, config.Weights{Typosquat: 50, Scripts: 50, Static: 50, Publisher: 50, VersionAnomaly: 50, Integrity: 50, Dependency: 50})
	if got.Score != 100 {
		t.Fatalf("score = %f, want 100", got.Score)
	}
}

func TestAssessExplainsItself(t *testing.T) {
	got := Assess(Input{
		Package: "a", Version: "1.0.0", IntegrityState: IntegrityMissing,
		StaticFindings: []analyzer.Finding{{Severity: analyzer.SeverityHigh}},
	}, weights())
	if len(got.Reasons) == 0 {
		t.Fatal("no reasons for a non-zero score")
	}
	if len(got.Evidence) == 0 {
		t.Fatal("no evidence for a non-zero score")
	}
}
