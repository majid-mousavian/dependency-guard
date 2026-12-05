// Author: Majid Mousavian Nezhadsadeghi
package npm

import (
	"strings"
	"testing"
)

func TestParsePackageName(t *testing.T) {
	cases := []struct {
		spec    string
		name    string
		version string
	}{
		{"lodash", "lodash", ""},
		{"lodash@4.17.21", "lodash", "4.17.21"},
		{"lodash@^4.17.0", "lodash", "^4.17.0"},
		{"@scope/pkg", "@scope/pkg", ""},
		{"@scope/pkg@1.2.3", "@scope/pkg", "1.2.3"},
		{"@scope/pkg@latest", "@scope/pkg", "latest"},
		{"  lodash@1.0.0  ", "lodash", "1.0.0"},
	}
	for _, tc := range cases {
		name, version, err := ParsePackageName(tc.spec)
		if err != nil {
			t.Fatalf("%q: %v", tc.spec, err)
		}
		if name != tc.name || version != tc.version {
			t.Fatalf("%q = %q,%q want %q,%q", tc.spec, name, version, tc.name, tc.version)
		}
	}
}

func TestParsePackageNameInvalid(t *testing.T) {
	bad := []string{
		"", "   ", "lodash extra", "lodash;rm -rf", "lodash/../etc", "lodash\\x",
		"@scope", "@scope/", "@scope/pkg@1.0.0@2.0.0", "lodash@", "lodash@1.0.0;id",
		strings.Repeat("a", MaxNameLength+1),
	}
	for _, spec := range bad {
		if _, _, err := ParsePackageName(spec); err == nil {
			t.Fatalf("expected error for %q", spec)
		}
	}
}

func TestValidateName(t *testing.T) {
	valid := []string{"lodash", "@types/node", "a", "pkg-name", "pkg.name", "pkg_name", "JSONStream"}
	for _, name := range valid {
		if err := ValidateName(name); err != nil {
			t.Fatalf("%q should be valid: %v", name, err)
		}
	}
	invalid := []string{"", "pkg name", "pkg/name/extra", ".hidden", "_private", "@scope", "@scope/", strings.Repeat("a", 300)}
	for _, name := range invalid {
		if err := ValidateName(name); err == nil {
			t.Fatalf("%q should be invalid", name)
		}
	}
}

func TestParseManifest(t *testing.T) {
	body := `{
		"name": "demo",
		"version": "1.0.0",
		"scripts": {"preinstall": "node setup.js", "install": "node-gyp rebuild", "test": "echo hi"},
		"dependencies": {"lodash": "^4.17.21"},
		"license": {"type": "MIT"}
	}`
	m, err := ParseManifest([]byte(body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if m.Name != "demo" || m.Version != "1.0.0" {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	scripts := m.LifecycleScriptMap()
	if len(scripts) != 2 {
		t.Fatalf("lifecycle scripts = %v", scripts)
	}
	if scripts["install"] != "node-gyp rebuild" {
		t.Fatalf("install script = %q", scripts["install"])
	}
	if m.LicenseString() != "MIT" {
		t.Fatalf("license = %q", m.LicenseString())
	}
	if m.DependencyList()["lodash"] != "^4.17.21" {
		t.Fatalf("dependencies = %v", m.DependencyList())
	}
}

func TestParseManifestInvalid(t *testing.T) {
	if _, err := ParseManifest(nil); err == nil {
		t.Fatal("empty manifest must fail")
	}
	if _, err := ParseManifest([]byte("{")); err == nil {
		t.Fatal("malformed manifest must fail")
	}
	if _, err := ParseManifest([]byte(`{"name":"bad name"}`)); err == nil {
		t.Fatal("invalid package name must fail")
	}
}

func TestParseLockfileV2(t *testing.T) {
	body := `{
		"name": "demo",
		"lockfileVersion": 2,
		"packages": {
			"": {"name": "demo", "version": "1.0.0"},
			"node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "integrity": "sha512-abc", "hasInstallScript": true}
		},
		"dependencies": {"lodash": {"version": "4.17.21"}}
	}`
	l, err := ParseLockfile([]byte(body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	flat := l.Flatten()
	if len(flat) != 1 {
		t.Fatalf("flattened = %v", flat)
	}
	entry := flat["lodash@4.17.21"]
	if entry.Integrity != "sha512-abc" || !entry.HasInstallScript {
		t.Fatalf("entry = %+v", entry)
	}
}

func TestParseLockfileV1(t *testing.T) {
	body := `{
		"name": "demo",
		"lockfileVersion": 1,
		"dependencies": {
			"lodash": {"version": "4.17.21", "integrity": "sha512-abc", "requires": {"dep": "1.0.0"},
				"dependencies": {"dep": {"version": "1.0.0", "integrity": "sha512-def"}}}
		}
	}`
	l, err := ParseLockfile([]byte(body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	flat := l.Flatten()
	if len(flat) != 2 {
		t.Fatalf("flattened = %v", flat)
	}
	if _, ok := flat["dep@1.0.0"]; !ok {
		t.Fatalf("nested dependency missing: %v", flat)
	}
}

func TestParseLockfileUnsupported(t *testing.T) {
	if _, err := ParseLockfile([]byte(`{"lockfileVersion":4,"packages":{}}`)); err == nil {
		t.Fatal("lockfile v4 must be rejected")
	}
	if _, err := ParseLockfile([]byte(`not json`)); err == nil {
		t.Fatal("malformed lockfile must fail")
	}
}

func FuzzParsePackageName(f *testing.F) {
	f.Add("lodash")
	f.Add("@scope/pkg@1.0.0")
	f.Add("lodash@^1.0.0")
	f.Add("bad name")
	f.Add("@x")
	f.Fuzz(func(t *testing.T, spec string) {
		name, _, err := ParsePackageName(spec)
		if err != nil {
			return
		}
		if err := ValidateName(name); err != nil {
			t.Fatalf("accepted %q but name %q is invalid: %v", spec, name, err)
		}
	})
}

func FuzzParseManifest(f *testing.F) {
	f.Add([]byte(`{"name":"a","version":"1.0.0"}`))
	f.Add([]byte(`{"scripts":{"install":"node x.js"}}`))
	f.Add([]byte(`{`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseManifest(data)
	})
}

func FuzzParseLockfile(f *testing.F) {
	f.Add([]byte(`{"lockfileVersion":3,"packages":{}}`))
	f.Add([]byte(`{"lockfileVersion":1,"dependencies":{}}`))
	f.Add([]byte(`{"lockfileVersion":9}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := ParseLockfile(data)
		if err != nil {
			return
		}
		_ = l.Flatten()
	})
}
