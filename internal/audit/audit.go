// Author: Majid Mousavian Nezhadsadeghi

// Package audit inspects the dependency tree of a project from its lockfile.
//
// It works offline by default. The lockfile is treated as untrusted input: it
// is parsed, never executed.
package audit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"depguard/internal/analyzer"
	"depguard/internal/cache"
	"depguard/internal/config"
	"depguard/internal/dependency"
	"depguard/internal/npm"
	"depguard/internal/policy"
	"depguard/internal/report"
	"depguard/internal/risk"
	"depguard/internal/typosquat"
	"depguard/internal/version"
)

// MaxPackages bounds the audit so a hostile lockfile cannot exhaust memory.
const MaxPackages = 500

// Options controls an audit.
type Options struct {
	Online bool
	Strict bool
}

// Auditor evaluates a project lockfile.
type Auditor struct {
	Config  *config.Config
	Cache   *cache.Store
	Rules   *analyzer.RuleSet
	Targets *typosquat.Engine
}

// New wires an auditor.
func New(cfg *config.Config, store *cache.Store) (*Auditor, error) {
	rules, err := analyzer.Default()
	if err != nil {
		return nil, err
	}
	targets, err := typosquat.DefaultTargets()
	if err != nil {
		return nil, err
	}
	return &Auditor{Config: cfg, Cache: store, Rules: rules, Targets: typosquat.NewEngine(targets)}, nil
}

// Audit analyses the lockfile in dir.
func (a *Auditor) Audit(ctx context.Context, dir string, opts Options) (*report.AuditReport, error) {
	start := time.Now()
	lockPath := filepath.Join(dir, "package-lock.json")
	data, err := os.ReadFile(lockPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("no package-lock.json in %s; run npm install --package-lock-only first", dir)
		}
		return nil, err
	}
	lock, err := npm.ParseLockfile(data)
	if err != nil {
		return nil, err
	}
	graph := dependency.FromLockfile(lock)
	structural := graph.Analyze()

	rep := &report.AuditReport{
		ToolVersion: version.Version,
		Mode:        modeLabel(opts.Online),
		Path:        dir,
		Notes:       []string{},
		Results:     []report.PackageResult{},
	}
	entries := graph.Entries
	if len(entries) > MaxPackages {
		rep.Notes = append(rep.Notes, fmt.Sprintf("lockfile contains %d packages; only the first %d were audited", len(entries), MaxPackages))
	}

	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > MaxPackages {
		keys = keys[:MaxPackages]
	}

	structuralByPackage := map[string][]dependency.Finding{}
	for _, f := range structural {
		structuralByPackage[f.Package] = append(structuralByPackage[f.Package], f)
	}

	eng := policy.New(a.Config.Policy, opts.Strict)
	for _, key := range keys {
		entry := entries[key]
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		findings := append([]dependency.Finding{}, structuralByPackage[entry.Name]...)
		matches := a.Targets.Analyze(entry.Name)
		for _, m := range matches {
			sev := analyzer.SeverityMedium
			if m.Score >= 85 {
				sev = analyzer.SeverityHigh
			}
			findings = append(findings, dependency.Finding{
				Severity: sev, Category: "dependency-name-similarity", Package: entry.Name,
				Message: fmt.Sprintf("name resembles the popular package %q (score %.0f)", m.Target, m.Score),
			})
		}
		scripts := map[string]string{}
		var scriptFindings []analyzer.Finding
		if entry.HasInstallScript {
			if manifest := readInstalledManifest(dir, entry.Name); manifest != nil {
				scripts = manifest.LifecycleScriptMap()
				for phase, body := range scripts {
					scriptFindings = append(scriptFindings, a.Rules.AnalyzeScript(phase, body)...)
				}
			}
		}
		integrityState := risk.IntegrityDeclared
		if entry.Integrity == "" {
			integrityState = risk.IntegrityMissing
		}
		in := risk.Input{
			Package: entry.Name, Version: entry.Version,
			TyposquatMatches:   matches,
			LifecycleScripts:   scripts,
			ScriptFindings:     scriptFindings,
			IntegrityState:     integrityState,
			DependencyFindings: findings,
			Now:                time.Now(),
		}
		assessment := risk.Assess(in, a.Config.Weights)
		decision := eng.Decide(assessment, in)

		result := report.PackageResult{
			Package: entry.Name, Version: entry.Version,
			Decision: decision.Action, RiskLevel: assessment.Level, RiskScore: assessment.Score,
			Reasons: decision.Reasons, Findings: []report.Finding{},
		}
		for _, f := range findings {
			result.Findings = append(result.Findings, report.Finding{
				Category: "dependency", Severity: f.Severity, RuleID: f.Category,
				Title: "Dependency graph observation", Detail: f.Message, Evidence: []string{f.Package},
			})
		}
		for _, f := range scriptFindings {
			result.Findings = append(result.Findings, report.Finding{
				Category: "lifecycle", Severity: f.Severity, RuleID: f.RuleID,
				Title: f.Title, Detail: f.Message, Evidence: []string{fmt.Sprintf("%s:%d", f.File, f.Line)},
			})
		}
		switch decision.Action {
		case report.DecisionAllow:
			rep.Allowed++
		case report.DecisionWarn:
			rep.Warned++
		case report.DecisionBlock:
			rep.Blocked++
		}
		rep.Results = append(rep.Results, result)
	}

	sort.SliceStable(rep.Results, func(i, j int) bool {
		if rep.Results[i].Decision != rep.Results[j].Decision {
			return decisionRank(rep.Results[i].Decision) > decisionRank(rep.Results[j].Decision)
		}
		return rep.Results[i].RiskScore > rep.Results[j].RiskScore
	})
	rep.Notes = append(rep.Notes,
		"audit is based on the lockfile and installed manifests; artifacts are not re-downloaded",
		"absence of findings is not proof of safety",
	)
	rep.DurationMS = time.Since(start).Milliseconds()
	return rep, nil
}

func readInstalledManifest(dir, name string) *npm.Manifest {
	data, err := os.ReadFile(filepath.Join(dir, "node_modules", filepath.FromSlash(name), "package.json"))
	if err != nil {
		return nil
	}
	m, err := npm.ParseManifest(data)
	if err != nil {
		return nil
	}
	return m
}

func modeLabel(online bool) string {
	if online {
		return "online"
	}
	return "offline"
}

func decisionRank(d string) int {
	switch d {
	case report.DecisionBlock:
		return 3
	case report.DecisionWarn:
		return 2
	case report.DecisionAllow:
		return 1
	default:
		return 0
	}
}
