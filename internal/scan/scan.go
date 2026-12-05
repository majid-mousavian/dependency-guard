// Author: Majid Mousavian Nezhadsadeghi

// Package scan coordinates a single package inspection: metadata, artifact,
// static analysis, risk assessment and policy decision.
//
// The scanner never executes package code. Artifacts are downloaded into a
// temporary staging directory, extracted with defensive limits and read as
// plain data.
package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"depguard/internal/analyzer"
	"depguard/internal/cache"
	"depguard/internal/config"
	"depguard/internal/dependency"
	"depguard/internal/integrity"
	"depguard/internal/npm"
	"depguard/internal/policy"
	"depguard/internal/report"
	"depguard/internal/resolver"
	"depguard/internal/risk"
	"depguard/internal/security"
	"depguard/internal/typosquat"
)

// Options controls one scan.
type Options struct {
	Online  bool
	Strict  bool
	Refresh bool
}

// Result is everything the scan learned.
type Result struct {
	Spec               string
	Resolved           *resolver.Resolved
	Manifest           *npm.Manifest
	Static             *analyzer.Result
	ScriptFindings     []analyzer.Finding
	DependencyFindings []dependency.Finding
	TyposquatMatches   []typosquat.Match
	IntegrityState     string
	IntegrityNote      string
	Assessment         risk.Assessment
	Decision           policy.Decision
	Findings           []report.Finding
	Notes              []string
	DurationMS         int64
	FromCache          bool
	ArtifactAvailable  bool
}

// Scanner holds the shared engines.
type Scanner struct {
	Config  *config.Config
	Cache   *cache.Store
	Client  *npm.Client
	Rules   *analyzer.RuleSet
	Targets *typosquat.Engine
	Online  bool
}

// New wires a scanner from configuration.
func New(cfg *config.Config, store *cache.Store, online bool) (*Scanner, error) {
	if cfg == nil {
		return nil, fmt.Errorf("configuration is required")
	}
	rules, err := analyzer.Default()
	if err != nil {
		return nil, err
	}
	targets, err := typosquat.DefaultTargets()
	if err != nil {
		return nil, err
	}
	return &Scanner{
		Config:  cfg,
		Cache:   store,
		Client:  npm.NewClient(cfg.Registry, cfg.Timeout(), !online),
		Rules:   rules,
		Targets: typosquat.NewEngine(targets),
		Online:  online,
	}, nil
}

// Scan analyses a package spec.
func (s *Scanner) Scan(ctx context.Context, spec string, opts Options) (*Result, error) {
	start := time.Now()
	name, version, err := npm.ParsePackageName(spec)
	if err != nil {
		return nil, err
	}
	res := &Result{Spec: spec, IntegrityState: risk.IntegrityUnverified}

	pack, cached, err := s.loadPackument(ctx, name, opts)
	if err != nil {
		return nil, err
	}
	res.FromCache = cached
	if cached {
		res.Notes = append(res.Notes, "registry metadata was read from the local cache")
	}

	resolved, err := resolver.FromPackument(pack, name, version)
	if err != nil {
		return nil, err
	}
	res.Resolved = resolved

	artifact, artifactFromCache, integrityState, integrityNote := s.loadArtifact(ctx, resolved, opts)
	res.IntegrityState = integrityState
	res.IntegrityNote = integrityNote
	if artifactFromCache {
		res.Notes = append(res.Notes, "artifact was read from the local cache")
	}
	if artifact == nil {
		res.Notes = append(res.Notes, "static analysis unavailable: artifact is not cached and the network is disabled")
	}

	var manifest *npm.Manifest
	if artifact != nil {
		dir, err := os.MkdirTemp("", "depguard-scan-*")
		if err != nil {
			return nil, fmt.Errorf("create staging directory: %w", err)
		}
		defer os.RemoveAll(dir)
		stats, err := security.ExtractTarGz(ctx, strings.NewReader(string(artifact)), dir, security.DefaultLimits())
		if err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("artifact extraction failed: %v", err))
			res.IntegrityState = risk.IntegrityMismatch
			res.IntegrityNote = "archive could not be safely extracted"
		} else {
			res.ArtifactAvailable = true
			res.Notes = append(res.Notes, fmt.Sprintf("extracted %d files (%d bytes)", stats.Files, stats.Bytes))
			if data, err := os.ReadFile(filepath.Join(dir, "package", "package.json")); err == nil {
				if m, err := npm.ParseManifest(data); err == nil {
					manifest = m
				} else {
					res.Notes = append(res.Notes, fmt.Sprintf("package.json could not be parsed: %v", err))
				}
			}
			if manifest != nil {
				static, err := s.Rules.AnalyzeDir(ctx, filepath.Join(dir, "package"), security.DefaultLimits())
				if err != nil {
					return nil, fmt.Errorf("static analysis: %w", err)
				}
				res.Static = static
			}
		}
	}

	scripts := map[string]string{}
	if manifest != nil {
		scripts = manifest.LifecycleScriptMap()
	} else if meta, ok := pack.Versions[resolved.Version]; ok {
		scripts = lifecycleScripts(meta.Scripts)
	}
	for phase, body := range scripts {
		res.ScriptFindings = append(res.ScriptFindings, s.Rules.AnalyzeScript(phase, body)...)
	}

	res.TyposquatMatches = s.Targets.Analyze(name)
	res.DependencyFindings = s.dependencyFindings(manifest)

	if integrityState == risk.IntegrityVerified {
		rep, err := s.Cache.ObserveIntegrity(resolved.Name, resolved.Version, resolved.Integrity)
		if err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("integrity store update failed: %v", err))
		} else if rep.Changed {
			res.DependencyFindings = append(res.DependencyFindings, dependency.Finding{
				Severity: analyzer.SeverityHigh, Category: "integrity-change", Package: resolved.Name,
				Message: "the same version was previously observed with a different integrity hash",
			})
			res.Notes = append(res.Notes, "integrity change detected against previous local observations")
		}
	}

	in := risk.Input{
		Package: resolved.Name, Version: resolved.Version,
		TyposquatMatches:   res.TyposquatMatches,
		LifecycleScripts:   scripts,
		ScriptFindings:     res.ScriptFindings,
		StaticFindings:     staticFindings(res.Static),
		IntegrityState:     integrityState,
		IntegrityNote:      integrityNote,
		DependencyFindings: res.DependencyFindings,
		Deprecated:         resolved.Deprecated != "",
		PublishedAt:        resolved.PublishedAt,
	}
	if opts.Online {
		in.Publisher = publisherFromPackument(pack, resolved)
	}
	res.Assessment = risk.Assess(in, s.Config.Weights)
	res.Decision = policy.New(s.Config.Policy, opts.Strict).Decide(res.Assessment, in)
	res.Findings = buildFindings(res)
	res.Notes = append(res.Notes, "no evidence of malicious behaviour is not proof of safety")
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

func (s *Scanner) loadPackument(ctx context.Context, name string, opts Options) (*npm.Packument, bool, error) {
	ttl := 24 * time.Hour
	if !opts.Refresh {
		if p, err := s.Cache.GetPackument(name, ttl); err == nil {
			return p, true, nil
		}
	}
	if !opts.Online {
		return nil, false, fmt.Errorf("no cached metadata for %q; run once with --online to populate the local cache", name)
	}
	p, err := s.Client.Packument(ctx, name)
	if err != nil {
		return nil, false, err
	}
	if err := s.Cache.PutPackument(name, p); err != nil {
		return p, false, nil
	}
	return p, false, nil
}

func (s *Scanner) loadArtifact(ctx context.Context, r *resolver.Resolved, opts Options) (data []byte, fromCache bool, state string, note string) {
	if !opts.Refresh {
		if path, err := s.Cache.GetTarball(r.Name, r.Version); err == nil {
			if raw, err := os.ReadFile(path); err == nil {
				if algo, err := integrity.Verify(raw, r.Integrity); err == nil {
					return raw, true, risk.IntegrityVerified, "integrity verified against cached artifact (" + algo + ")"
				}
				note = "cached artifact does not match the recorded integrity"
				state = risk.IntegrityMismatch
			}
		}
	}
	if !s.Online {
		if state == "" {
			state = risk.IntegrityUnverified
			note = "artifact is not available offline"
		}
		return nil, false, state, note
	}
	raw, err := s.Client.Download(ctx, r.Tarball, security.DefaultLimits().MaxArchiveBytes)
	if err != nil {
		return nil, false, risk.IntegrityUnverified, fmt.Sprintf("artifact download failed: %v", err)
	}
	algo, err := integrity.Verify(raw, r.Integrity)
	if err != nil {
		return raw, false, risk.IntegrityMismatch, "artifact does not match the registry integrity hash"
	}
	if _, err := s.Cache.PutTarball(r.Name, r.Version, strings.NewReader(string(raw))); err != nil {
		// Caching is an optimisation; a failure must not fail the scan.
		return raw, false, risk.IntegrityVerified, "integrity verified (" + algo + "); cache write failed"
	}
	return raw, false, risk.IntegrityVerified, "integrity verified (" + algo + ")"
}

func lifecycleScripts(scripts map[string]string) map[string]string {
	out := map[string]string{}
	for _, phase := range npm.LifecycleScripts {
		if v, ok := scripts[phase]; ok && strings.TrimSpace(v) != "" {
			out[phase] = v
		}
	}
	return out
}

func staticFindings(r *analyzer.Result) []analyzer.Finding {
	if r == nil {
		return nil
	}
	return r.Findings
}

func (s *Scanner) dependencyFindings(m *npm.Manifest) []dependency.Finding {
	if m == nil {
		return nil
	}
	deps := m.DependencyList()
	if len(deps) == 0 {
		return nil
	}
	names := make([]string, 0, len(deps))
	for name := range deps {
		names = append(names, name)
	}
	if len(names) > 100 {
		names = names[:100]
	}
	var out []dependency.Finding
	for _, dep := range names {
		for _, match := range s.Targets.Analyze(dep) {
			sev := analyzer.SeverityMedium
			if match.Score >= 85 {
				sev = analyzer.SeverityHigh
			}
			out = append(out, dependency.Finding{
				Severity: sev, Category: "dependency-name-similarity", Package: dep,
				Message: fmt.Sprintf("dependency %q resembles the popular package %q (score %.0f)", dep, match.Target, match.Score),
			})
		}
	}
	return out
}

func publisherFromPackument(pack *npm.Packument, r *resolver.Resolved) *risk.Publisher {
	p := &risk.Publisher{
		Maintainers:    r.Maintainers,
		HasRepository:  r.Repository != "",
		RepositoryURL:  r.Repository,
		AccountAgeDays: -1,
	}
	if t, ok := pack.Time["created"]; ok {
		if parsed, err := time.Parse(time.RFC3339, t); err == nil {
			p.AccountAgeDays = int(time.Since(parsed).Hours() / 24)
		}
	}
	return p
}

func buildFindings(res *Result) []report.Finding {
	out := make([]report.Finding, 0)
	for _, m := range res.TyposquatMatches {
		sev := report.SeverityMedium
		if m.Score >= 85 {
			sev = report.SeverityHigh
		}
		out = append(out, report.Finding{
			Category: "typosquat", Severity: sev, RuleID: "typosquat",
			Title:    "Package name resembles a popular package",
			Detail:   fmt.Sprintf("%q resembles %q: %s", res.Resolved.Name, m.Target, m.Reason),
			Evidence: []string{fmt.Sprintf("score=%.0f target_tier=%s", m.Score, m.Tier)},
		})
	}
	for _, f := range res.ScriptFindings {
		out = append(out, report.Finding{
			Category: "lifecycle", Severity: f.Severity, RuleID: f.RuleID,
			Title: f.Title, Detail: f.Message,
			Evidence: []string{fmt.Sprintf("%s:%d", f.File, f.Line), f.Snippet},
		})
	}
	if res.Static != nil {
		for _, f := range res.Static.Findings {
			out = append(out, report.Finding{
				Category: "static", Severity: f.Severity, RuleID: f.RuleID,
				Title: f.Title, Detail: f.Message,
				Evidence: []string{fmt.Sprintf("%s:%d", f.File, f.Line), f.Snippet},
			})
		}
	}
	for _, f := range res.DependencyFindings {
		out = append(out, report.Finding{
			Category: "dependency", Severity: f.Severity, RuleID: f.Category,
			Title: "Dependency graph observation", Detail: f.Message,
			Evidence: []string{f.Package},
		})
	}
	switch res.IntegrityState {
	case risk.IntegrityMismatch:
		out = append(out, report.Finding{
			Category: "integrity", Severity: report.SeverityCritical, RuleID: "integrity-mismatch",
			Title: "Artifact integrity mismatch", Detail: res.IntegrityNote,
			Evidence: []string{"artifact hash differs from the registry record"},
		})
	case risk.IntegrityMissing, risk.IntegrityUnverified:
		out = append(out, report.Finding{
			Category: "integrity", Severity: report.SeverityMedium, RuleID: "integrity-unverified",
			Title: "Artifact integrity not verified", Detail: res.IntegrityNote,
		})
	}
	return out
}
