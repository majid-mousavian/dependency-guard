// Author: Majid Mousavian Nezhadsadeghi

// Package policy converts an assessment into an enforcement decision.
//
// Hard safety failures always block. Score thresholds are configurable and the
// strict profile lowers them. Name similarity alone can never block a package.
package policy

import (
	"fmt"
	"strings"

	"depguard/internal/analyzer"
	"depguard/internal/config"
	"depguard/internal/risk"
)

// Enforcement actions.
const (
	ActionAllow = "ALLOW"
	ActionWarn  = "WARN"
	ActionBlock = "BLOCK"
)

// Engine evaluates configured policy.
type Engine struct {
	Settings config.PolicySettings
	Strict   bool
}

// New builds an engine.
func New(settings config.PolicySettings, strict bool) *Engine {
	return &Engine{Settings: settings, Strict: strict}
}

// Decision is the outcome plus its justification.
type Decision struct {
	Action  string   `json:"action"`
	Reasons []string `json:"reasons"`
}

// Decide applies policy to an assessment.
func (e *Engine) Decide(a risk.Assessment, in risk.Input) Decision {
	var reasons []string
	block := func(reason string) Decision {
		return Decision{Action: ActionBlock, Reasons: append([]string{reason}, reasons...)}
	}

	if containsFold(e.Settings.BlockList, in.Package) {
		return block(fmt.Sprintf("package %q is on the configured block list", in.Package))
	}
	if in.IntegrityState == risk.IntegrityMismatch {
		return block("artifact integrity does not match the recorded hash")
	}
	if hasSeverity(in.StaticFindings, analyzer.SeverityCritical) {
		return block("static analysis found a critical-severity indicator")
	}
	if hasSeverity(in.ScriptFindings, analyzer.SeverityCritical) {
		return block("a lifecycle script contains a critical-severity indicator")
	}

	if containsFold(e.Settings.AllowList, in.Package) {
		if a.Score >= 70 {
			return Decision{Action: ActionWarn, Reasons: []string{
				fmt.Sprintf("package %q is allow-listed but the risk score is %.0f/100; review recommended", in.Package, a.Score),
			}}
		}
		return Decision{Action: ActionAllow, Reasons: []string{fmt.Sprintf("package %q is on the configured allow list", in.Package)}}
	}

	warn, blockAt := e.Settings.WarnThreshold, e.Settings.BlockThreshold
	if e.Strict {
		warn, blockAt = e.Settings.StrictWarnThreshold, e.Settings.StrictBlockThreshold
	}
	// Name similarity alone never blocks: it can escalate to a warning only.
	if a.Score < warn {
		for _, m := range in.TyposquatMatches {
			if m.Score >= 90 && m.Tier == "high" {
				return Decision{Action: ActionWarn, Reasons: []string{
					fmt.Sprintf("name closely resembles the popular package %q; manual confirmation required", m.Target),
				}}
			}
		}
		return Decision{Action: ActionAllow, Reasons: []string{
			fmt.Sprintf("risk score %.0f/100 is below the warning threshold %.0f", a.Score, warn),
		}}
	}
	if a.Score < blockAt {
		return Decision{Action: ActionWarn, Reasons: []string{
			fmt.Sprintf("risk score %.0f/100 is between the warning threshold %.0f and the block threshold %.0f", a.Score, warn, blockAt),
		}}
	}
	reasons = append(reasons, fmt.Sprintf("risk score %.0f/100 reaches the block threshold %.0f", a.Score, blockAt))
	return Decision{Action: ActionBlock, Reasons: reasons}
}

// ScriptsAllowed reports whether install scripts may run for a package.
func (e *Engine) ScriptsAllowed(pkg string, findings []analyzer.Finding) bool {
	if hasSeverity(findings, analyzer.SeverityCritical) || hasSeverity(findings, analyzer.SeverityHigh) {
		return false
	}
	return containsFold(e.Settings.AllowedScriptPackages, pkg)
}

func hasSeverity(findings []analyzer.Finding, severity string) bool {
	for _, f := range findings {
		if strings.EqualFold(f.Severity, severity) {
			return true
		}
	}
	return false
}

func containsFold(list []string, value string) bool {
	for _, v := range list {
		if strings.EqualFold(strings.TrimSpace(v), value) {
			return true
		}
	}
	return false
}
