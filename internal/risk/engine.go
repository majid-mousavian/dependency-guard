// Author: Majid Mousavian Nezhadsadeghi

// Package risk turns collected evidence into an explainable risk score.
//
// The model is deliberately simple and transparent: every signal has a fixed
// weight and the report lists each contribution. The score is an ordinal
// prioritisation aid, not a calibrated probability.
package risk

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"depguard/internal/analyzer"
	"depguard/internal/config"
	"depguard/internal/dependency"
	"depguard/internal/typosquat"
)

// Integrity states.
const (
	IntegrityVerified   = "verified"
	IntegrityDeclared   = "declared"
	IntegrityMismatch   = "mismatch"
	IntegrityMissing    = "missing"
	IntegrityUnverified = "unverified"
)

// Publisher summarises optional registry signals.
type Publisher struct {
	Maintainers    int
	HasRepository  bool
	RepositoryURL  string
	AccountAgeDays int // negative when unknown
}

// Input carries every evidence category into the engine.
type Input struct {
	Package            string
	Version            string
	TyposquatMatches   []typosquat.Match
	LifecycleScripts   map[string]string
	ScriptFindings     []analyzer.Finding
	StaticFindings     []analyzer.Finding
	IntegrityState     string
	IntegrityNote      string
	DependencyFindings []dependency.Finding
	Publisher          *Publisher
	Deprecated         bool
	PublishedAt        time.Time
	Now                time.Time
}

// Assessment is the output of the model.
type Assessment struct {
	Score    float64  `json:"score"`
	Level    string   `json:"level"`
	Reasons  []string `json:"reasons"`
	Evidence []string `json:"evidence"`
}

// Assess computes the score. Weights come from configuration so operators can
// tune the model without changing code.
func Assess(in Input, w config.Weights) Assessment {
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	var reasons, evidence []string
	add := func(points float64, reason string) {
		if points > 0 {
			reasons = append(reasons, fmt.Sprintf("%s (+%.1f)", reason, points))
		}
	}
	score := 0.0

	// 1. Name similarity.
	maxTypo := 0.0
	for _, m := range in.TyposquatMatches {
		if m.Score > maxTypo {
			maxTypo = m.Score
		}
		evidence = append(evidence, fmt.Sprintf("typosquat: %s resembles %s (score %.0f)", in.Package, m.Target, m.Score))
	}
	if maxTypo > 0 {
		pts := maxTypo / 100 * w.Typosquat
		score += pts
		add(pts, fmt.Sprintf("package name resembles a popular package (%.0f/100)", maxTypo))
	}

	// 2. Lifecycle scripts.
	scriptSeverity := analyzer.MaxSeverity(in.ScriptFindings)
	if len(in.LifecycleScripts) > 0 {
		phases := make([]string, 0, len(in.LifecycleScripts))
		for p := range in.LifecycleScripts {
			phases = append(phases, p)
		}
		sort.Strings(phases)
		evidence = append(evidence, fmt.Sprintf("lifecycle scripts present: %s", strings.Join(phases, ", ")))
		factor := 0.15
		switch scriptSeverity {
		case analyzer.SeverityCritical:
			factor = 1.0
		case analyzer.SeverityHigh:
			factor = 0.7
		case analyzer.SeverityMedium:
			factor = 0.4
		case analyzer.SeverityLow:
			factor = 0.2
		}
		pts := factor * w.Scripts
		score += pts
		add(pts, fmt.Sprintf("install-time scripts present with %s findings", severityLabel(scriptSeverity)))
	}

	// 3. Static analysis.
	staticSeverity := analyzer.MaxSeverity(in.StaticFindings)
	if staticSeverity != "" {
		factor := severityFactor(staticSeverity)
		pts := factor * w.Static
		score += pts
		add(pts, fmt.Sprintf("static analysis found %s evidence", staticSeverity))
	}
	counts := analyzer.CountBySeverity(in.StaticFindings)
	for _, sev := range []string{analyzer.SeverityCritical, analyzer.SeverityHigh, analyzer.SeverityMedium, analyzer.SeverityLow} {
		if counts[sev] > 0 {
			evidence = append(evidence, fmt.Sprintf("static findings %s: %d", sev, counts[sev]))
		}
	}

	// 4. Publisher signals (only meaningful with online metadata).
	if in.Publisher != nil {
		p := in.Publisher
		pts := 0.0
		if p.Maintainers == 0 {
			pts += 0.7 * w.Publisher
		} else if p.Maintainers == 1 {
			pts += 0.1 * w.Publisher
		}
		if !p.HasRepository {
			pts += 0.3 * w.Publisher
		}
		if p.AccountAgeDays >= 0 && p.AccountAgeDays < 30 {
			pts += 0.4 * w.Publisher
		}
		if pts > w.Publisher {
			pts = w.Publisher
		}
		if pts > 0 {
			score += pts
			add(pts, "publisher metadata is thin or new")
			evidence = append(evidence, fmt.Sprintf("maintainers=%d repository=%v account_age_days=%d", p.Maintainers, p.HasRepository, p.AccountAgeDays))
		}
	}

	// 5. Version anomalies.
	anomaly := 0.0
	if in.Deprecated {
		anomaly += 0.5 * w.VersionAnomaly
		evidence = append(evidence, "version is marked deprecated in the registry")
	}
	if !in.PublishedAt.IsZero() {
		age := in.Now.Sub(in.PublishedAt)
		if age >= 0 && age < 7*24*time.Hour {
			anomaly += 0.4 * w.VersionAnomaly
			evidence = append(evidence, fmt.Sprintf("version published %.1f days ago", age.Hours()/24))
		}
	}
	if anomaly > 0 {
		score += anomaly
		add(anomaly, "version metadata anomaly")
	}

	// 6. Integrity.
	integrityPts := 0.0
	switch in.IntegrityState {
	case IntegrityMismatch:
		integrityPts = w.Integrity
		evidence = append(evidence, "integrity mismatch: artifact hash differs from the recorded hash")
	case IntegrityMissing:
		integrityPts = 0.5 * w.Integrity
		evidence = append(evidence, "no integrity hash available for verification")
	case IntegrityUnverified:
		integrityPts = 0.3 * w.Integrity
		evidence = append(evidence, "integrity could not be verified")
	case IntegrityVerified:
		evidence = append(evidence, "artifact integrity verified")
	case IntegrityDeclared:
		evidence = append(evidence, "integrity hash is declared but the artifact was not re-verified")
	}
	if integrityPts > 0 {
		score += integrityPts
		add(integrityPts, "artifact integrity problem")
	}

	// 7. Dependency structure.
	if len(in.DependencyFindings) > 0 {
		depSeverity := analyzer.MaxSeverityOf(severityOf(in.DependencyFindings))
		factor := 0.2
		switch depSeverity {
		case analyzer.SeverityHigh:
			factor = 0.8
		case analyzer.SeverityMedium:
			factor = 0.4
		}
		pts := factor * w.Dependency
		score += pts
		add(pts, "dependency graph anomalies")
		evidence = append(evidence, fmt.Sprintf("dependency findings: %d", len(in.DependencyFindings)))
	}

	if score > 100 {
		score = 100
	}
	if score < 0 {
		score = 0
	}
	return Assessment{Score: score, Level: Level(score), Reasons: reasons, Evidence: evidence}
}

func severityLabel(s string) string {
	if s == "" {
		return "no"
	}
	return s
}

func severityFactor(s string) float64 {
	switch s {
	case analyzer.SeverityCritical:
		return 1.0
	case analyzer.SeverityHigh:
		return 0.8
	case analyzer.SeverityMedium:
		return 0.5
	case analyzer.SeverityLow:
		return 0.2
	default:
		return 0
	}
}

func severityOf(findings []dependency.Finding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.Severity)
	}
	return out
}

// Level maps a score to a risk level.
func Level(score float64) string {
	switch {
	case score >= 70:
		return "critical"
	case score >= 50:
		return "high"
	case score >= 25:
		return "medium"
	default:
		return "low"
	}
}
