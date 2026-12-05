// Author: Majid Mousavian Nezhadsadeghi

// Package report renders inspection results as human readable text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Severity names used in output.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// Decision values.
const (
	DecisionAllow = "ALLOW"
	DecisionWarn  = "WARN"
	DecisionBlock = "BLOCK"
)

// Finding is one item of evidence in a report.
type Finding struct {
	Category string   `json:"category"`
	Severity string   `json:"severity"`
	RuleID   string   `json:"rule_id,omitempty"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Evidence []string `json:"evidence,omitempty"`
}

// ScanReport is the complete result of one package inspection.
type ScanReport struct {
	ToolVersion     string    `json:"tool_version"`
	Spec            string    `json:"spec"`
	Package         string    `json:"package"`
	PackageVersion  string    `json:"package_version"`
	Registry        string    `json:"registry"`
	Mode            string    `json:"mode"`
	Integrity       string    `json:"integrity"`
	Decision        string    `json:"decision"`
	RiskScore       float64   `json:"risk_score"`
	RiskLevel       string    `json:"risk_level"`
	Findings        []Finding `json:"findings"`
	Reasons         []string  `json:"reasons"`
	Evidence        []string  `json:"evidence"`
	Recommendation  string    `json:"recommendation"`
	Notes           []string  `json:"notes"`
	DurationMS      int64     `json:"duration_ms"`
	Installed       bool      `json:"installed"`
	ScriptsExecuted bool      `json:"scripts_executed"`
}

// PackageResult is one row of an audit.
type PackageResult struct {
	Package   string    `json:"package"`
	Version   string    `json:"version"`
	Decision  string    `json:"decision"`
	RiskLevel string    `json:"risk_level"`
	RiskScore float64   `json:"risk_score"`
	Findings  []Finding `json:"findings"`
	Reasons   []string  `json:"reasons"`
}

// AuditReport summarises a whole project.
type AuditReport struct {
	ToolVersion string          `json:"tool_version"`
	Mode        string          `json:"mode"`
	Path        string          `json:"path"`
	Results     []PackageResult `json:"results"`
	Allowed     int             `json:"allowed"`
	Warned      int             `json:"warned"`
	Blocked     int             `json:"blocked"`
	Notes       []string        `json:"notes"`
	DurationMS  int64           `json:"duration_ms"`
}

// JSON serialises any report value.
func JSON(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}

const (
	colorReset  = "\x1b[0m"
	colorRed    = "\x1b[31m"
	colorGreen  = "\x1b[32m"
	colorYellow = "\x1b[33m"
	colorCyan   = "\x1b[36m"
	colorBold   = "\x1b[1m"
	colorDim    = "\x1b[2m"
)

func paint(color, text string, enabled bool) string {
	if !enabled {
		return text
	}
	return color + text + colorReset
}

func decisionColor(decision string) string {
	switch decision {
	case DecisionAllow:
		return colorGreen
	case DecisionWarn:
		return colorYellow
	case DecisionBlock:
		return colorRed
	default:
		return colorReset
	}
}

// ScanText renders a scan report for a terminal.
func ScanText(r *ScanReport, color bool) string {
	var b strings.Builder
	b.WriteString(paint(colorBold, "Dependency Guard "+r.ToolVersion, color) + "\n")
	b.WriteString(strings.Repeat("-", 62) + "\n")
	field := func(name, value string) {
		b.WriteString(fmt.Sprintf("%-11s %s\n", name, value))
	}
	field("Package", r.Package+"@"+r.PackageVersion)
	field("Registry", r.Registry)
	field("Mode", r.Mode)
	field("Integrity", r.Integrity)
	field("Decision", paint(decisionColor(r.Decision), r.Decision, color))
	field("Risk", fmt.Sprintf("%.0f/100 (%s)", r.RiskScore, r.RiskLevel))
	field("Duration", fmt.Sprintf("%d ms", r.DurationMS))
	if r.Installed {
		installed := "yes"
		if r.ScriptsExecuted {
			installed += " (lifecycle scripts executed)"
		} else {
			installed += " (lifecycle scripts skipped)"
		}
		field("Installed", installed)
	}
	b.WriteString("\n")

	if len(r.Findings) == 0 {
		b.WriteString("Findings\n  none\n\n")
	} else {
		b.WriteString(paint(colorBold, "Findings", color) + "\n")
		for _, f := range r.Findings {
			b.WriteString(fmt.Sprintf("  [%s] %s %s\n", f.Severity, f.Category, f.RuleID))
			b.WriteString("      " + f.Title + "\n")
			if f.Detail != "" {
				b.WriteString("      " + wrap(f.Detail, 74) + "\n")
			}
			for _, e := range f.Evidence {
				b.WriteString(paint(colorDim, "      evidence: "+e, color) + "\n")
			}
		}
		b.WriteString("\n")
	}
	if len(r.Reasons) > 0 {
		b.WriteString(paint(colorBold, "Reasons", color) + "\n")
		for _, reason := range r.Reasons {
			b.WriteString("  - " + reason + "\n")
		}
		b.WriteString("\n")
	}
	if len(r.Evidence) > 0 {
		b.WriteString(paint(colorBold, "Evidence", color) + "\n")
		for _, e := range r.Evidence {
			b.WriteString("  - " + e + "\n")
		}
		b.WriteString("\n")
	}
	if r.Recommendation != "" {
		b.WriteString(paint(colorBold, "Recommended action", color) + "\n  " + wrap(r.Recommendation, 74) + "\n\n")
	}
	if len(r.Notes) > 0 {
		b.WriteString(paint(colorBold, "Notes", color) + "\n")
		for _, n := range r.Notes {
			b.WriteString("  - " + n + "\n")
		}
	}
	return b.String()
}

// AuditText renders an audit report for a terminal.
func AuditText(a *AuditReport, color bool) string {
	var b strings.Builder
	b.WriteString(paint(colorBold, "Dependency Guard "+a.ToolVersion+" - project audit", color) + "\n")
	b.WriteString(strings.Repeat("-", 62) + "\n")
	b.WriteString(fmt.Sprintf("%-11s %s\n", "Path", a.Path))
	b.WriteString(fmt.Sprintf("%-11s %s\n", "Mode", a.Mode))
	b.WriteString(fmt.Sprintf("%-11s %d ms\n", "Duration", a.DurationMS))
	b.WriteString(fmt.Sprintf("%-11s %d allowed, %d warned, %d blocked\n\n", "Summary", a.Allowed, a.Warned, a.Blocked))

	if len(a.Results) == 0 {
		b.WriteString("No packages were found in the lockfile.\n")
	}
	for _, r := range a.Results {
		line := fmt.Sprintf("%-10s %-45s %5.0f  %s\n",
			paint(decisionColor(r.Decision), r.Decision, color),
			truncate(r.Package+"@"+r.Version, 45), r.RiskScore, r.RiskLevel)
		b.WriteString(line)
		for _, reason := range r.Reasons {
			b.WriteString(paint(colorDim, "    "+reason, color) + "\n")
		}
	}
	if len(a.Notes) > 0 {
		b.WriteString("\n" + paint(colorBold, "Notes", color) + "\n")
		for _, n := range a.Notes {
			b.WriteString("  - " + n + "\n")
		}
	}
	return b.String()
}

// SortFindings orders findings by severity.
func SortFindings(findings []Finding) {
	rank := map[string]int{SeverityCritical: 5, SeverityHigh: 4, SeverityMedium: 3, SeverityLow: 2, SeverityInfo: 1}
	sort.SliceStable(findings, func(i, j int) bool {
		return rank[findings[i].Severity] > rank[findings[j].Severity]
	})
}

func wrap(text string, width int) string {
	if len(text) <= width {
		return text
	}
	var out []string
	words := strings.Fields(text)
	line := ""
	for _, w := range words {
		if line == "" {
			line = w
			continue
		}
		if len(line)+1+len(w) > width {
			out = append(out, line)
			line = w
			continue
		}
		line += " " + w
	}
	if line != "" {
		out = append(out, line)
	}
	return strings.Join(out, "\n      ")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "~"
}
