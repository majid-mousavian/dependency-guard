// Author: Majid Mousavian Nezhadsadeghi
package policy

import (
	"testing"

	"depguard/internal/analyzer"
	"depguard/internal/config"
	"depguard/internal/risk"
	"depguard/internal/typosquat"
)

func settings() config.PolicySettings {
	return config.PolicySettings{
		WarnThreshold: 40, BlockThreshold: 70,
		StrictWarnThreshold: 25, StrictBlockThreshold: 55,
	}
}

func TestDecideAllow(t *testing.T) {
	d := New(settings(), false).Decide(risk.Assessment{Score: 10}, risk.Input{Package: "a", IntegrityState: risk.IntegrityVerified})
	if d.Action != ActionAllow {
		t.Fatalf("action = %q", d.Action)
	}
}

func TestDecideWarn(t *testing.T) {
	d := New(settings(), false).Decide(risk.Assessment{Score: 50}, risk.Input{Package: "a", IntegrityState: risk.IntegrityVerified})
	if d.Action != ActionWarn {
		t.Fatalf("action = %q", d.Action)
	}
}

func TestDecideBlock(t *testing.T) {
	d := New(settings(), false).Decide(risk.Assessment{Score: 80}, risk.Input{Package: "a", IntegrityState: risk.IntegrityVerified})
	if d.Action != ActionBlock {
		t.Fatalf("action = %q", d.Action)
	}
}

func TestIntegrityMismatchAlwaysBlocks(t *testing.T) {
	s := settings()
	s.AllowList = []string{"trusted"}
	d := New(s, false).Decide(risk.Assessment{Score: 0}, risk.Input{Package: "trusted", IntegrityState: risk.IntegrityMismatch})
	if d.Action != ActionBlock {
		t.Fatalf("action = %q, want BLOCK", d.Action)
	}
}

func TestCriticalFindingBlocks(t *testing.T) {
	d := New(settings(), false).Decide(risk.Assessment{Score: 0}, risk.Input{
		Package: "a", IntegrityState: risk.IntegrityVerified,
		StaticFindings: []analyzer.Finding{{Severity: analyzer.SeverityCritical}},
	})
	if d.Action != ActionBlock {
		t.Fatalf("action = %q, want BLOCK", d.Action)
	}
}

func TestBlockList(t *testing.T) {
	s := settings()
	s.BlockList = []string{"bad-pkg"}
	d := New(s, false).Decide(risk.Assessment{Score: 0}, risk.Input{Package: "bad-pkg", IntegrityState: risk.IntegrityVerified})
	if d.Action != ActionBlock {
		t.Fatalf("action = %q, want BLOCK", d.Action)
	}
}

func TestAllowList(t *testing.T) {
	s := settings()
	s.AllowList = []string{"trusted"}
	d := New(s, false).Decide(risk.Assessment{Score: 50}, risk.Input{Package: "trusted", IntegrityState: risk.IntegrityVerified})
	if d.Action != ActionAllow {
		t.Fatalf("action = %q, want ALLOW", d.Action)
	}
}

func TestStrictThresholds(t *testing.T) {
	d := New(settings(), true).Decide(risk.Assessment{Score: 30}, risk.Input{Package: "a", IntegrityState: risk.IntegrityVerified})
	if d.Action != ActionWarn {
		t.Fatalf("strict action = %q, want WARN", d.Action)
	}
	d = New(settings(), true).Decide(risk.Assessment{Score: 60}, risk.Input{Package: "a", IntegrityState: risk.IntegrityVerified})
	if d.Action != ActionBlock {
		t.Fatalf("strict action = %q, want BLOCK", d.Action)
	}
}

func TestTyposquatAloneNeverBlocks(t *testing.T) {
	d := New(settings(), false).Decide(risk.Assessment{Score: 20}, risk.Input{
		Package: "lodahs", IntegrityState: risk.IntegrityVerified,
		TyposquatMatches: []typosquat.Match{{Target: "lodash", Tier: "high", Score: 99}},
	})
	if d.Action == ActionBlock {
		t.Fatal("name similarity alone must not block")
	}
	if d.Action != ActionWarn {
		t.Fatalf("action = %q, want WARN", d.Action)
	}
}

func TestScriptsAllowed(t *testing.T) {
	s := settings()
	s.AllowedScriptPackages = []string{"native-helper"}
	e := New(s, false)
	if !e.ScriptsAllowed("native-helper", nil) {
		t.Fatal("allow-listed package should run scripts")
	}
	if e.ScriptsAllowed("native-helper", []analyzer.Finding{{Severity: analyzer.SeverityHigh}}) {
		t.Fatal("high severity script finding must prevent execution")
	}
	if e.ScriptsAllowed("other", nil) {
		t.Fatal("unknown package must not run scripts")
	}
}
