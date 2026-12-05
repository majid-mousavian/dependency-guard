// Author: Majid Mousavian Nezhadsadeghi

// Package analyzer performs static, pattern-based inspection of package files
// and lifecycle scripts without executing any of them.
//
// Findings are indicators. A pattern match is evidence that a human or a policy
// engine should review, never proof that a package is malicious.
package analyzer

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"depguard/internal/security"
)

// defaultRules is the built-in rule set. It is embedded so an installed binary
// works without a separate data directory.
//
//go:embed rules/default-rules.json
var defaultRules []byte

// Default loads the embedded rule set.
func Default() (*RuleSet, error) { return LoadRules(defaultRules) }

// Severity levels ordered from most to least severe.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// Scope restricts where a rule applies.
const (
	ScopeFile   = "file"
	ScopeScript = "script"
	ScopeBoth   = "both"
)

// Rule is one static analysis rule.
type Rule struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Scope       string `json:"scope"`
	Pattern     string `json:"pattern"`
	Message     string `json:"message"`
	Explanation string `json:"explanation"`
	compiled    *regexp.Regexp
}

// RuleSet is a validated collection of rules.
type RuleSet struct {
	Version int    `json:"version"`
	Rules   []Rule `json:"rules"`
}

// Finding is a single piece of evidence.
type Finding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Message     string `json:"message"`
	Explanation string `json:"explanation"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Snippet     string `json:"snippet"`
}

// Result aggregates a scan.
type Result struct {
	Findings     []Finding
	FilesScanned int
	FilesSkipped int
	BytesScanned int64
	DurationMS   int64
}

// LoadRules parses and validates a rules document.
func LoadRules(data []byte) (*RuleSet, error) {
	var rs RuleSet
	if err := json.Unmarshal(data, &rs); err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	if len(rs.Rules) == 0 {
		return nil, errors.New("rule set is empty")
	}
	seen := map[string]bool{}
	for i := range rs.Rules {
		r := &rs.Rules[i]
		if r.ID == "" || r.Title == "" || r.Pattern == "" || r.Message == "" {
			return nil, fmt.Errorf("rule #%d is missing id, title, pattern or message", i)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		switch r.Severity {
		case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		default:
			return nil, fmt.Errorf("rule %q has invalid severity %q", r.ID, r.Severity)
		}
		switch r.Scope {
		case ScopeFile, ScopeScript, ScopeBoth:
		default:
			return nil, fmt.Errorf("rule %q has invalid scope %q", r.ID, r.Scope)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("rule %q has an invalid pattern: %w", r.ID, err)
		}
		r.compiled = re
	}
	return &rs, nil
}

// AnalyzeDir walks a directory and applies file-scoped rules.
func (rs *RuleSet) AnalyzeDir(ctx context.Context, dir string, lim security.Limits) (*Result, error) {
	start := time.Now()
	res := &Result{}
	if lim.MaxFileBytes <= 0 {
		lim = security.DefaultLimits()
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == "node_modules" || name == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			res.FilesSkipped++
			return nil
		}
		if !analyzableExt(path) {
			res.FilesSkipped++
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > lim.MaxFileBytes {
			res.FilesSkipped++
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if isBinary(data) {
			res.FilesSkipped++
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			rel = path
		}
		res.FilesScanned++
		res.BytesScanned += int64(len(data))
		res.Findings = append(res.Findings, rs.AnalyzeBytes(string(data), filepath.ToSlash(rel), ScopeFile, 100)...)
		if len(res.Findings) > 2000 {
			return errors.New("too many findings; aborting scan")
		}
		return nil
	})
	res.DurationMS = time.Since(start).Milliseconds()
	if res.Findings == nil {
		res.Findings = []Finding{}
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		if SeverityRank(res.Findings[i].Severity) != SeverityRank(res.Findings[j].Severity) {
			return SeverityRank(res.Findings[i].Severity) > SeverityRank(res.Findings[j].Severity)
		}
		return res.Findings[i].RuleID < res.Findings[j].RuleID
	})
	return res, err
}

// AnalyzeScript applies script-scoped rules to one lifecycle script.
func (rs *RuleSet) AnalyzeScript(phase, content string) []Finding {
	return rs.AnalyzeBytes(content, "package.json:scripts."+phase, ScopeScript, 50)
}

// AnalyzeBytes applies matching rules to arbitrary text.
func (rs *RuleSet) AnalyzeBytes(content, file, scope string, cap int) []Finding {
	if strings.TrimSpace(content) == "" {
		return nil
	}
	var out []Finding
	for _, r := range rs.Rules {
		if r.Scope != scope && r.Scope != ScopeBoth {
			continue
		}
		matches := r.compiled.FindAllStringIndex(content, 50)
		for _, m := range matches {
			if len(out) >= cap {
				return out
			}
			line := 1 + strings.Count(content[:m[0]], "\n")
			out = append(out, Finding{
				RuleID: r.ID, Severity: r.Severity, Title: r.Title,
				Message: r.Message, Explanation: r.Explanation,
				File: file, Line: line, Snippet: snippetAt(content, m[0]),
			})
		}
	}
	return out
}

func snippetAt(content string, offset int) string {
	start := strings.LastIndexByte(content[:offset], '\n') + 1
	end := strings.IndexByte(content[offset:], '\n')
	if end < 0 {
		end = len(content)
	} else {
		end += offset
	}
	line := strings.TrimSpace(content[start:end])
	if len(line) > 200 {
		line = line[:200] + "..."
	}
	return line
}

var analyzableExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true,
	".jsx": true, ".json": true, ".sh": true, ".bash": true, ".py": true,
	".rb": true, ".php": true, ".pl": true, ".ps1": true, ".cmd": true, ".bat": true,
}

func analyzableExt(path string) bool {
	return analyzableExts[strings.ToLower(filepath.Ext(path))]
}

// isBinary treats a NUL byte in the first block as binary content.
func isBinary(data []byte) bool {
	if len(data) > 512 {
		data = data[:512]
	}
	return bytes.IndexByte(data, 0) >= 0
}

// SeverityRank orders severities; higher is more severe.
func SeverityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// MaxSeverity returns the most severe finding.
func MaxSeverity(findings []Finding) string {
	return MaxSeverityOf(severitiesOf(findings))
}

// MaxSeverityOf returns the highest severity among severity names.
func MaxSeverityOf(sevs []string) string {
	rank := 0
	name := ""
	for _, s := range sevs {
		if r := SeverityRank(s); r > rank {
			rank = r
			name = s
		}
	}
	return name
}

func severitiesOf(findings []Finding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.Severity)
	}
	return out
}

// CountBySeverity returns findings per severity.
func CountBySeverity(findings []Finding) map[string]int {
	out := map[string]int{}
	for _, f := range findings {
		out[f.Severity]++
	}
	return out
}

// ReadLine is a helper used by tests to build deterministic content.
func ReadLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
}
