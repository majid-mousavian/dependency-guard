// Author: Majid Mousavian Nezhadsadeghi

// Package dependency builds a dependency graph from an npm lockfile and
// reports structural anomalies such as duplicate versions, missing integrity
// data and unusual resolved URLs.
package dependency

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"depguard/internal/analyzer"
	"depguard/internal/npm"
)

// Finding is one structural observation.
type Finding struct {
	Severity string `json:"severity"`
	Category string `json:"category"`
	Package  string `json:"package"`
	Message  string `json:"message"`
}

// Graph is a flattened lockfile view.
type Graph struct {
	RootName         string
	RootDependencies map[string]string
	Entries          map[string]npm.LockEntry
}

// FromLockfile builds a graph from a parsed lockfile.
func FromLockfile(l *npm.Lockfile) *Graph {
	g := &Graph{RootName: l.Name, Entries: l.Flatten()}
	if g.Entries == nil {
		g.Entries = map[string]npm.LockEntry{}
	}
	if l.LockfileVersion >= 2 {
		if root, ok := l.Packages[""]; ok && root != nil {
			g.RootDependencies = root.Dependencies
		}
	}
	return g
}

// Analyze inspects the graph and returns findings ordered by severity.
func (g *Graph) Analyze() []Finding {
	var out []Finding
	byName := map[string][]npm.LockEntry{}
	for _, e := range g.Entries {
		byName[e.Name] = append(byName[e.Name], e)
	}

	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		entries := byName[name]
		if len(entries) > 1 {
			versions := make([]string, 0, len(entries))
			for _, e := range entries {
				versions = append(versions, e.Version)
			}
			sort.Strings(versions)
			out = append(out, Finding{
				Severity: analyzer.SeverityLow, Category: "duplicate-version", Package: name,
				Message: fmt.Sprintf("%d versions are installed: %s", len(entries), strings.Join(versions, ", ")),
			})
		}
	}

	for _, e := range g.Entries {
		if e.Integrity == "" && e.Resolved != "" {
			out = append(out, Finding{
				Severity: analyzer.SeverityMedium, Category: "missing-integrity", Package: e.Name,
				Message: "lockfile entry has no integrity hash",
			})
		}
		if e.Resolved != "" {
			if u, err := url.Parse(e.Resolved); err == nil {
				switch u.Scheme {
				case "http":
					out = append(out, Finding{
						Severity: analyzer.SeverityHigh, Category: "insecure-resolved", Package: e.Name,
						Message: "artifact is resolved over plain HTTP",
					})
				case "git", "git+ssh", "git+https", "file":
					out = append(out, Finding{
						Severity: analyzer.SeverityMedium, Category: "non-registry-source", Package: e.Name,
						Message: fmt.Sprintf("artifact comes from %s, not a registry tarball", u.Scheme),
					})
				}
			} else {
				out = append(out, Finding{
					Severity: analyzer.SeverityMedium, Category: "invalid-resolved", Package: e.Name,
					Message: "resolved URL cannot be parsed",
				})
			}
		}
		if e.HasInstallScript {
			out = append(out, Finding{
				Severity: analyzer.SeverityMedium, Category: "install-script", Package: e.Name,
				Message: "package declares an install lifecycle script",
			})
		}
	}

	// Root dependencies that are required but not present in the lockfile.
	for dep := range g.RootDependencies {
		if _, ok := byName[dep]; !ok {
			out = append(out, Finding{
				Severity: analyzer.SeverityMedium, Category: "unresolved-dependency", Package: dep,
				Message: "required by the project root but missing from the lockfile",
			})
		}
	}

	// Dependencies that are required but not present in the lockfile.
	for _, e := range g.Entries {
		for dep := range e.Dependencies {
			if _, ok := byName[dep]; !ok {
				out = append(out, Finding{
					Severity: analyzer.SeverityMedium, Category: "unresolved-dependency", Package: dep,
					Message: fmt.Sprintf("required by %s but missing from the lockfile", e.Name),
				})
			}
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		return analyzer.SeverityRank(out[i].Severity) > analyzer.SeverityRank(out[j].Severity)
	})
	return out
}
