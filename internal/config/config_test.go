// Author: Majid Mousavian Nezhadsadeghi
package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaults(t *testing.T) {
	cfg := Default()
	if cfg.Registry != DefaultRegistry {
		t.Fatalf("registry = %q", cfg.Registry)
	}
	if cfg.Timeout() <= 0 {
		t.Fatal("timeout must be positive")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	if cfg.Policy.WarnThreshold >= cfg.Policy.BlockThreshold {
		t.Fatal("warn threshold must be below block threshold")
	}
}

func TestLoadMerge(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	data := `{
		"registry": "https://registry.example.test/",
		"timeout_seconds": 7,
		"policy": {"warn_threshold": 30, "block_threshold": 60}
	}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Registry != "https://registry.example.test/" {
		t.Fatalf("registry = %q", cfg.Registry)
	}
	if cfg.TimeoutSeconds != 7 {
		t.Fatalf("timeout = %d", cfg.TimeoutSeconds)
	}
	if cfg.Policy.WarnThreshold != 30 || cfg.Policy.BlockThreshold != 60 {
		t.Fatalf("policy = %+v", cfg.Policy)
	}
	if cfg.Weights.Static == 0 {
		t.Fatal("default weights must survive a partial config")
	}
}

func TestLoadInvalid(t *testing.T) {
	cases := map[string]string{
		"bad json":     `{`,
		"bad scheme":   `{"registry":"ftp://example.com"}`,
		"no host":      `{"registry":"https://"}`,
		"timeout zero": `{"timeout_seconds":0}`,
		"thresholds":   `{"policy":{"warn_threshold":80,"block_threshold":60}}`,
		"negative wt":  `{"weights":{"static":-1}}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("expected an error for %s", name)
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected an error for a missing file")
	}
}

func TestCacheDirFromXDG(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", "/tmp/depguard-test-cache")
	if got := DefaultCacheDir(); !strings.HasSuffix(got, filepath.Join("depguard-test-cache", "depguard")) {
		t.Fatalf("cache dir = %q", got)
	}
}
