// Author: Majid Mousavian Nezhadsadeghi
package config

import (
	"testing"
)

func FuzzParseConfig(f *testing.F) {
	f.Add([]byte(`{"registry":"https://registry.npmjs.org"}`))
	f.Add([]byte(`{"policy":{"warn_threshold":30,"block_threshold":60}}`))
	f.Add([]byte(`{`))
	f.Add([]byte(`{"timeout_seconds":100000}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(data)
		if err != nil {
			return
		}
		if cfg.Registry == "" {
			t.Fatal("config accepted without a registry")
		}
		if cfg.Timeout() <= 0 {
			t.Fatalf("invalid timeout: %d", cfg.TimeoutSeconds)
		}
		if cfg.Policy.WarnThreshold >= cfg.Policy.BlockThreshold {
			t.Fatal("invalid thresholds accepted")
		}
	})
}

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(`{"registry":"https://registry.example.test","timeout_seconds":5}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cfg.TimeoutSeconds != 5 {
		t.Fatalf("timeout = %d", cfg.TimeoutSeconds)
	}
}
