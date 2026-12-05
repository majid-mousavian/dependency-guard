// Author: Majid Mousavian Nezhadsadeghi
package report

import (
	"encoding/json"
	"strings"
	"testing"
)

func sample() *ScanReport {
	return &ScanReport{
		ToolVersion: "1.0.0", Spec: "demo", Package: "demo", PackageVersion: "1.0.0",
		Registry: "https://registry.test", Mode: "online", Integrity: "verified",
		Decision: DecisionWarn, RiskScore: 45, RiskLevel: "medium",
		Findings: []Finding{{Category: "static", Severity: SeverityMedium, RuleID: "eval", Title: "Dynamic code", Detail: "eval() used", Evidence: []string{"index.js:1"}}},
		Reasons:  []string{"risk score 45"}, Evidence: []string{"integrity verified"},
		Recommendation: "review", Notes: []string{"note"}, DurationMS: 12,
	}
}

func TestScanJSON(t *testing.T) {
	data, err := JSON(sample())
	if err != nil {
		t.Fatal(err)
	}
	var back ScanReport
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.Decision != DecisionWarn || back.Package != "demo" {
		t.Fatalf("round trip = %+v", back)
	}
	if len(back.Findings) != 1 || back.Findings[0].RuleID != "eval" {
		t.Fatalf("findings = %+v", back.Findings)
	}
}

func TestScanText(t *testing.T) {
	text := ScanText(sample(), false)
	for _, want := range []string{"demo@1.0.0", "WARN", "45/100", "Dynamic code", "index.js:1", "review"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b[") {
		t.Fatal("colour codes present with colour disabled")
	}
}

func TestScanTextColor(t *testing.T) {
	text := ScanText(sample(), true)
	if !strings.Contains(text, "\x1b[") {
		t.Fatal("expected colour codes")
	}
}

func TestAuditText(t *testing.T) {
	a := &AuditReport{
		ToolVersion: "1.0.0", Mode: "offline", Path: "/tmp/project",
		Results: []PackageResult{{Package: "demo", Version: "1.0.0", Decision: DecisionBlock, RiskLevel: "high", RiskScore: 80}},
		Allowed: 0, Warned: 0, Blocked: 1, Notes: []string{"note"},
	}
	text := AuditText(a, false)
	for _, want := range []string{"project audit", "/tmp/project", "BLOCK", "demo@1.0.0", "0 allowed, 0 warned, 1 blocked"} {
		if !strings.Contains(text, want) {
			t.Fatalf("audit text missing %q:\n%s", want, text)
		}
	}
}

func TestSortFindings(t *testing.T) {
	findings := []Finding{{Severity: SeverityLow}, {Severity: SeverityCritical}, {Severity: SeverityMedium}}
	SortFindings(findings)
	if findings[0].Severity != SeverityCritical || findings[2].Severity != SeverityLow {
		t.Fatalf("order = %+v", findings)
	}
}
