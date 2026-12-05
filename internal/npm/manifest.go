// Author: Majid Mousavian Nezhadsadeghi

// Package npm implements the npm adapter: package name parsing, manifest and
// lockfile decoding, and the registry data model.
//
// The adapter never executes package code. It only reads structured data.
package npm

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// MaxNameLength is the npm limit for a package name.
const MaxNameLength = 214

// LifecycleScripts lists npm lifecycle phases that run during installation.
var LifecycleScripts = []string{
	"preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare",
}

// ParsePackageName splits a package spec such as "lodash@^4.17.0" or
// "@scope/pkg@1.2.3" into its name and version range. An empty version means
// "no range supplied"; the resolver decides what that implies.
func ParsePackageName(spec string) (name, version string, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", "", errors.New("package spec is empty")
	}
	if len(spec) > 512 {
		return "", "", errors.New("package spec is too long")
	}
	if strings.ContainsAny(spec, " \t\r\n") {
		return "", "", errors.New("package spec must not contain whitespace")
	}
	if strings.Contains(spec, "\\") {
		return "", "", errors.New("package spec must not contain backslashes")
	}

	rest := spec
	if strings.HasPrefix(rest, "@") {
		slash := strings.IndexByte(rest, '/')
		if slash < 2 || slash == len(rest)-1 {
			return "", "", errors.New("invalid scoped package name")
		}
		scope := rest[1:slash]
		if err := validateNamePart(scope); err != nil {
			return "", "", fmt.Errorf("invalid scope %q: %w", scope, err)
		}
	}

	at := strings.LastIndexByte(rest, '@')
	if at > 0 {
		name = rest[:at]
		version = rest[at+1:]
		if version == "" {
			return "", "", errors.New("version is empty after '@'")
		}
	} else {
		name = rest
	}
	if err := ValidateName(name); err != nil {
		return "", "", err
	}
	if version != "" {
		if err := validateVersionRange(version); err != nil {
			return "", "", err
		}
	}
	return name, version, nil
}

// ValidateName checks a full npm package name, including optional scope.
func ValidateName(name string) error {
	if name == "" {
		return errors.New("package name is empty")
	}
	if len(name) > MaxNameLength {
		return fmt.Errorf("package name is longer than %d characters", MaxNameLength)
	}
	parts := strings.SplitN(name, "/", 2)
	if strings.HasPrefix(name, "@") {
		if len(parts) != 2 {
			return errors.New("scoped package name must contain a slash")
		}
		scope := strings.TrimPrefix(parts[0], "@")
		if scope == "" {
			return errors.New("scope must not be empty")
		}
		if err := validateNamePart(scope); err != nil {
			return fmt.Errorf("invalid scope: %w", err)
		}
		return validateNamePart(parts[1])
	}
	if len(parts) != 1 {
		return errors.New("package name must not contain a slash")
	}
	return validateNamePart(name)
}

func validateNamePart(part string) error {
	if part == "" {
		return errors.New("name part is empty")
	}
	if len(part) > MaxNameLength {
		return errors.New("name part is too long")
	}
	for _, r := range part {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r):
		case r == '-' || r == '_' || r == '.':
		default:
			return fmt.Errorf("character %q is not allowed", string(r))
		}
	}
	if strings.HasPrefix(part, ".") || strings.HasPrefix(part, "_") {
		return errors.New("name part must not start with '.' or '_'")
	}
	return nil
}

func validateVersionRange(v string) error {
	if v == "" {
		return errors.New("version is empty")
	}
	if len(v) > 128 {
		return errors.New("version is too long")
	}
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case r == '.' || r == '-' || r == '+' || r == '^' || r == '~' || r == '>' || r == '<' || r == '=' || r == '*' || r == '|' || r == ' ' || r == 'x' || r == 'X':
		default:
			return fmt.Errorf("character %q is not allowed in a version range", string(r))
		}
	}
	return nil
}

// Manifest is the subset of package.json that matters for security analysis.
type Manifest struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Private              bool              `json:"private"`
	Scripts              map[string]string `json:"scripts"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	BundleDependencies   []string          `json:"bundleDependencies"`
	Workspaces           []string          `json:"workspaces"`
	License              json.RawMessage   `json:"license"`
	Repository           json.RawMessage   `json:"repository"`
	Engines              json.RawMessage   `json:"engines"`
	OS                   json.RawMessage   `json:"os"`
	CPU                  json.RawMessage   `json:"cpu"`
}

// ParseManifest decodes package.json content.
func ParseManifest(data []byte) (*Manifest, error) {
	if len(data) == 0 {
		return nil, errors.New("package.json is empty")
	}
	var m Manifest
	dec := json.NewDecoder(strings.NewReader(string(data)))
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("parse package.json: %w", err)
	}
	if m.Name != "" {
		if err := ValidateName(m.Name); err != nil {
			return nil, fmt.Errorf("package.json: %w", err)
		}
	}
	return &m, nil
}

// LifecycleScriptMap returns only lifecycle scripts keyed by phase.
func (m *Manifest) LifecycleScriptMap() map[string]string {
	out := make(map[string]string)
	for _, phase := range LifecycleScripts {
		if v, ok := m.Scripts[phase]; ok && strings.TrimSpace(v) != "" {
			out[phase] = v
		}
	}
	return out
}

// DependencyList merges all dependency maps into one name -> range map.
func (m *Manifest) DependencyList() map[string]string {
	out := make(map[string]string)
	for _, src := range []map[string]string{m.Dependencies, m.DevDependencies, m.PeerDependencies, m.OptionalDependencies} {
		for k, v := range src {
			out[k] = v
		}
	}
	return out
}

// LicenseString renders the license field whether it is a string or an object.
func (m *Manifest) LicenseString() string {
	return rawStringOrObjectField(m.License, "type")
}

// RepositoryString renders the repository field whether it is a string or an object.
func (m *Manifest) RepositoryString() string {
	return rawStringOrObjectField(m.Repository, "url")
}

func rawStringOrObjectField(raw json.RawMessage, field string) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var obj map[string]string
	if err := json.Unmarshal(raw, &obj); err == nil {
		return obj[field]
	}
	return ""
}

// LockPackage is one entry of the "packages" map (lockfile v2/v3).
type LockPackage struct {
	Name             string            `json:"name"`
	Version          string            `json:"version"`
	Resolved         string            `json:"resolved"`
	Integrity        string            `json:"integrity"`
	Dev              bool              `json:"dev"`
	Optional         bool              `json:"optional"`
	Dependencies     map[string]string `json:"dependencies"`
	DevDependencies  map[string]string `json:"devDependencies"`
	Engines          map[string]string `json:"engines"`
	Bin              json.RawMessage   `json:"bin"`
	HasInstallScript bool              `json:"hasInstallScript"`
	License          json.RawMessage   `json:"license"`
}

// LockDependency is one entry of the legacy "dependencies" map (lockfile v1).
type LockDependency struct {
	Version      string                     `json:"version"`
	Resolved     string                     `json:"resolved"`
	Integrity    string                     `json:"integrity"`
	Dev          bool                       `json:"dev"`
	Optional     bool                       `json:"optional"`
	Requires     map[string]string          `json:"requires"`
	Dependencies map[string]*LockDependency `json:"dependencies"`
}

// Lockfile models every lockfile version npm has produced.
type Lockfile struct {
	Name            string                     `json:"name"`
	Version         string                     `json:"version"`
	LockfileVersion int                        `json:"lockfileVersion"`
	Packages        map[string]*LockPackage    `json:"packages"`
	Dependencies    map[string]*LockDependency `json:"dependencies"`
}

// SupportedLockfileVersions lists the lockfile versions this adapter understands.
var SupportedLockfileVersions = []int{1, 2, 3}

// ParseLockfile decodes package-lock.json and rejects unsupported versions.
func ParseLockfile(data []byte) (*Lockfile, error) {
	if len(data) == 0 {
		return nil, errors.New("package-lock.json is empty")
	}
	var l Lockfile
	dec := json.NewDecoder(strings.NewReader(string(data)))
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("parse package-lock.json: %w", err)
	}
	supported := false
	for _, v := range SupportedLockfileVersions {
		if l.LockfileVersion == v {
			supported = true
			break
		}
	}
	if !supported {
		return nil, fmt.Errorf("unsupported lockfileVersion %d (supported: %v)", l.LockfileVersion, SupportedLockfileVersions)
	}
	if l.LockfileVersion >= 2 && l.Packages == nil {
		return nil, errors.New("lockfile declares packages but contains none")
	}
	return &l, nil
}

// LockEntry is a flattened dependency node.
type LockEntry struct {
	Name             string
	Version          string
	Resolved         string
	Integrity        string
	Dev              bool
	Optional         bool
	HasInstallScript bool
	Dependencies     map[string]string
}

// Flatten normalises v1 and v2/v3 lockfiles into name@version entries.
func (l *Lockfile) Flatten() map[string]LockEntry {
	out := make(map[string]LockEntry)
	if l.LockfileVersion == 1 {
		for name, dep := range l.Dependencies {
			flattenV1(out, name, dep)
		}
		return out
	}
	for key, pkg := range l.Packages {
		if key == "" {
			continue // the project root itself
		}
		name := pkg.Name
		if name == "" {
			name = nameFromPackagesKey(key)
		}
		if name == "" {
			continue
		}
		out[name+"@"+pkg.Version] = LockEntry{
			Name: name, Version: pkg.Version, Resolved: pkg.Resolved,
			Integrity: pkg.Integrity, Dev: pkg.Dev, Optional: pkg.Optional,
			HasInstallScript: pkg.HasInstallScript, Dependencies: pkg.Dependencies,
		}
	}
	return out
}

func flattenV1(out map[string]LockEntry, name string, dep *LockDependency) {
	if dep == nil {
		return
	}
	out[name+"@"+dep.Version] = LockEntry{
		Name: name, Version: dep.Version, Resolved: dep.Resolved,
		Integrity: dep.Integrity, Dev: dep.Dev, Optional: dep.Optional,
		Dependencies: dep.Requires,
	}
	for childName, child := range dep.Dependencies {
		flattenV1(out, childName, child)
	}
}

func nameFromPackagesKey(key string) string {
	idx := strings.LastIndex(key, "node_modules/")
	if idx < 0 {
		return ""
	}
	return key[idx+len("node_modules/"):]
}
