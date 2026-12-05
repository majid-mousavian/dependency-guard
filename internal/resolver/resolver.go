// Author: Majid Mousavian Nezhadsadeghi

// Package resolver turns a package spec into a concrete registry version and
// artifact location. It implements the subset of npm semver ranges that appear
// in dependency declarations.
package resolver

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"depguard/internal/npm"
)

// Resolved is the outcome of resolution.
type Resolved struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Tarball     string    `json:"tarball"`
	Integrity   string    `json:"integrity"`
	Shasum      string    `json:"shasum"`
	Deprecated  string    `json:"deprecated,omitempty"`
	PublishedAt time.Time `json:"published_at"`
	Versions    int       `json:"versions"`
	Maintainers int       `json:"maintainers"`
	Repository  string    `json:"repository,omitempty"`
}

// Errors returned by resolution.
var (
	ErrNoVersion   = errors.New("no version satisfies the requested range")
	ErrNoTarball   = errors.New("registry version has no tarball URL")
	ErrNoIntegrity = errors.New("registry version has no integrity hash")
)

// Resolve fetches the packument and selects a version.
func Resolve(ctx context.Context, client *npm.Client, name, version string) (*Resolved, error) {
	pack, err := client.Packument(ctx, name)
	if err != nil {
		return nil, err
	}
	return FromPackument(pack, name, version)
}

// FromPackument selects a version from an already fetched packument. It is
// used by the offline path, where metadata comes from the local cache.
func FromPackument(pack *npm.Packument, name, version string) (*Resolved, error) {
	if pack == nil {
		return nil, errors.New("packument is nil")
	}
	if pack.Name != "" && pack.Name != name {
		return nil, fmt.Errorf("registry returned %q for %q", pack.Name, name)
	}
	if len(pack.Versions) == 0 {
		return nil, fmt.Errorf("package %q has no published versions", name)
	}

	want := strings.TrimSpace(version)
	selected := ""
	if want == "" || want == "latest" || want == "*" {
		if tag, ok := pack.DistTags["latest"]; ok {
			selected = tag
		}
	} else {
		selected = selectVersion(pack, want)
	}
	if selected == "" {
		return nil, fmt.Errorf("%w: %s@%s", ErrNoVersion, name, want)
	}
	meta, ok := pack.Versions[selected]
	if !ok {
		return nil, fmt.Errorf("version %s@%s is missing from the registry document", name, selected)
	}
	if meta.Dist.Tarball == "" {
		return nil, fmt.Errorf("%w: %s@%s", ErrNoTarball, name, selected)
	}
	if meta.Dist.Integrity == "" {
		return nil, fmt.Errorf("%w: %s@%s", ErrNoIntegrity, name, selected)
	}
	res := &Resolved{
		Name: name, Version: selected, Tarball: meta.Dist.Tarball,
		Integrity: meta.Dist.Integrity, Shasum: meta.Dist.Shasum,
		Deprecated: meta.Deprecated, Versions: len(pack.Versions),
		Maintainers: len(meta.Maintainers), Repository: meta.RepositoryURL(),
	}
	if t, ok := pack.Time[selected]; ok {
		if parsed, err := time.Parse(time.RFC3339, t); err == nil {
			res.PublishedAt = parsed
		}
	}
	if res.Maintainers == 0 {
		res.Maintainers = len(pack.Maintainers)
	}
	return res, nil
}

// selectVersion returns the highest version satisfying the range.
func selectVersion(pack *npm.Packument, rng string) string {
	versions := make([]string, 0, len(pack.Versions))
	for v := range pack.Versions {
		versions = append(versions, v)
	}
	sort.Slice(versions, func(i, j int) bool {
		a, errA := parseSemver(versions[i])
		b, errB := parseSemver(versions[j])
		if errA != nil || errB != nil {
			return versions[i] < versions[j]
		}
		return a.compare(b) > 0
	})
	// Exact match first.
	if _, ok := pack.Versions[strings.TrimPrefix(rng, "v")]; ok {
		return strings.TrimPrefix(rng, "v")
	}
	for _, v := range versions {
		if satisfies(v, rng) {
			return v
		}
	}
	return ""
}

type semver struct {
	major, minor, patch int
	pre                 string
}

func parseSemver(v string) (semver, error) {
	s := semver{}
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if v == "" {
		return s, errors.New("empty version")
	}
	if idx := strings.IndexByte(v, '+'); idx >= 0 {
		v = v[:idx]
	}
	if idx := strings.IndexByte(v, '-'); idx >= 0 {
		s.pre = v[idx+1:]
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) > 3 {
		return s, fmt.Errorf("invalid semver %q", v)
	}
	nums := make([]int, 3)
	for i, p := range parts {
		if p == "" {
			return s, fmt.Errorf("invalid semver %q", v)
		}
		if strings.ContainsAny(p, "xX*") {
			// Wildcard versions are handled by range parsing, not here.
			return s, fmt.Errorf("wildcard version %q", v)
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return s, fmt.Errorf("invalid semver %q", v)
		}
		nums[i] = n
	}
	s.major, s.minor, s.patch = nums[0], nums[1], nums[2]
	return s, nil
}

func (s semver) compare(o semver) int {
	if s.major != o.major {
		return cmpInt(s.major, o.major)
	}
	if s.minor != o.minor {
		return cmpInt(s.minor, o.minor)
	}
	if s.patch != o.patch {
		return cmpInt(s.patch, o.patch)
	}
	if s.pre == o.pre {
		return 0
	}
	if s.pre == "" {
		return 1
	}
	if o.pre == "" {
		return -1
	}
	return comparePre(s.pre, o.pre)
}

func comparePre(a, b string) int {
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		an, aerr := strconv.Atoi(as[i])
		bn, berr := strconv.Atoi(bs[i])
		if aerr == nil && berr == nil {
			if an != bn {
				return cmpInt(an, bn)
			}
			continue
		}
		if aerr != nil && berr != nil {
			if c := strings.Compare(as[i], bs[i]); c != 0 {
				return c
			}
			continue
		}
		if aerr != nil {
			return -1
		}
		return 1
	}
	return cmpInt(len(as), len(bs))
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// satisfies reports whether version satisfies an npm range.
func satisfies(version, rng string) bool {
	v, err := parseSemver(version)
	if err != nil {
		return false
	}
	rng = strings.TrimSpace(rng)
	// A prerelease only satisfies a range that itself mentions a prerelease.
	if v.pre != "" && !strings.Contains(rng, "-") {
		return false
	}
	if rng == "" || rng == "*" || rng == "latest" {
		return true
	}
	for _, alternative := range strings.Split(rng, "||") {
		if satisfiesAll(v, strings.TrimSpace(alternative)) {
			return true
		}
	}
	return false
}

func satisfiesAll(v semver, rng string) bool {
	if rng == "" || rng == "*" {
		return true
	}
	for _, part := range strings.Fields(rng) {
		if !satisfiesOne(v, part) {
			return false
		}
	}
	return true
}

func satisfiesOne(v semver, part string) bool {
	part = strings.TrimPrefix(part, "v")
	switch {
	case part == "*" || part == "x" || part == "X":
		return true
	case strings.HasPrefix(part, ">="):
		return cmpWithBase(v, part[2:], func(c int) bool { return c >= 0 })
	case strings.HasPrefix(part, "<="):
		return cmpWithBase(v, part[2:], func(c int) bool { return c <= 0 })
	case strings.HasPrefix(part, ">"):
		return cmpWithBase(v, part[1:], func(c int) bool { return c > 0 })
	case strings.HasPrefix(part, "<"):
		return cmpWithBase(v, part[1:], func(c int) bool { return c < 0 })
	case strings.HasPrefix(part, "^"):
		return satisfiesCaret(v, part[1:])
	case strings.HasPrefix(part, "~"):
		return satisfiesTilde(v, part[1:])
	case strings.HasPrefix(part, "="):
		return cmpWithBase(v, part[1:], func(c int) bool { return c == 0 })
	default:
		if strings.ContainsAny(part, "xX*") {
			return satisfiesWildcard(v, part)
		}
		return cmpWithBase(v, part, func(c int) bool { return c == 0 })
	}
}

func cmpWithBase(v semver, base string, keep func(int) bool) bool {
	b, err := parseSemver(base)
	if err != nil {
		return false
	}
	return keep(v.compare(b))
}

func satisfiesCaret(v semver, base string) bool {
	b, err := parseSemver(base)
	if err != nil {
		return false
	}
	if v.compare(b) < 0 {
		return false
	}
	if b.major > 0 {
		return v.major == b.major
	}
	if b.minor > 0 {
		return v.major == 0 && v.minor == b.minor
	}
	return v.major == 0 && v.minor == 0 && v.patch == b.patch
}

func satisfiesTilde(v semver, base string) bool {
	b, err := parseSemver(base)
	if err != nil {
		return false
	}
	if v.compare(b) < 0 {
		return false
	}
	return v.major == b.major && v.minor == b.minor
}

func satisfiesWildcard(v semver, pattern string) bool {
	parts := strings.Split(pattern, ".")
	if len(parts) == 0 {
		return true
	}
	if parts[0] == "x" || parts[0] == "X" || parts[0] == "*" {
		return true
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || v.major != major {
		return false
	}
	if len(parts) == 1 || parts[1] == "x" || parts[1] == "X" || parts[1] == "*" {
		return true
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil || v.minor != minor {
		return false
	}
	if len(parts) == 2 || parts[2] == "x" || parts[2] == "X" || parts[2] == "*" {
		return true
	}
	patch, err := strconv.Atoi(parts[2])
	return err == nil && v.patch == patch
}
