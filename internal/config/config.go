// Author: Majid Mousavian Nezhadsadeghi

// Package config loads, validates and normalises Dependency Guard settings.
//
// Configuration is deliberately small and file based. A missing config file is
// not an error: built-in defaults are used instead. Values supplied on disk are
// merged over the defaults so partial configuration files stay valid.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// DefaultRegistry is the public npm registry used when nothing else is set.
const DefaultRegistry = "https://registry.npmjs.org"

// DefaultCacheDirName is the directory created under the user cache root.
const DefaultCacheDirName = "depguard"

// Weights controls how much each evidence category contributes to the risk
// score. The sum of all categories is capped at 100 during scoring.
type Weights struct {
	Typosquat      float64 `json:"typosquat"`
	Scripts        float64 `json:"scripts"`
	Static         float64 `json:"static"`
	Publisher      float64 `json:"publisher"`
	VersionAnomaly float64 `json:"version_anomaly"`
	Integrity      float64 `json:"integrity"`
	Dependency     float64 `json:"dependency"`
}

// PolicySettings holds decision thresholds and explicit lists.
type PolicySettings struct {
	WarnThreshold         float64  `json:"warn_threshold"`
	BlockThreshold        float64  `json:"block_threshold"`
	StrictWarnThreshold   float64  `json:"strict_warn_threshold"`
	StrictBlockThreshold  float64  `json:"strict_block_threshold"`
	AllowList             []string `json:"allow_list"`
	BlockList             []string `json:"block_list"`
	AllowedScriptPackages []string `json:"allowed_script_packages"`
}

// Config is the fully resolved runtime configuration.
type Config struct {
	Registry       string         `json:"registry"`
	CacheDir       string         `json:"cache_dir"`
	TimeoutSeconds int            `json:"timeout_seconds"`
	UserAgent      string         `json:"user_agent"`
	Weights        Weights        `json:"weights"`
	Policy         PolicySettings `json:"policy"`
}

// Default returns the built-in configuration.
func Default() *Config {
	return &Config{
		Registry:       DefaultRegistry,
		CacheDir:       DefaultCacheDir(),
		TimeoutSeconds: 30,
		UserAgent:      "depguard/1.0.0",
		Weights: Weights{
			Typosquat:      25,
			Scripts:        15,
			Static:         25,
			Publisher:      10,
			VersionAnomaly: 5,
			Integrity:      15,
			Dependency:     5,
		},
		Policy: PolicySettings{
			WarnThreshold:        40,
			BlockThreshold:       70,
			StrictWarnThreshold:  25,
			StrictBlockThreshold: 55,
		},
	}
}

// DefaultCacheDir resolves the user cache directory following XDG conventions.
func DefaultCacheDir() string {
	if base := os.Getenv("XDG_CACHE_HOME"); base != "" {
		return filepath.Join(base, DefaultCacheDirName)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), DefaultCacheDirName)
	}
	return filepath.Join(home, ".cache", DefaultCacheDirName)
}

// Timeout converts the configured seconds into a duration.
func (c *Config) Timeout() time.Duration {
	if c.TimeoutSeconds <= 0 {
		return 30 * time.Second
	}
	return time.Duration(c.TimeoutSeconds) * time.Second
}

// Load reads path when it is non-empty and merges it over the defaults.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	cfg, err = Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes configuration bytes over the defaults.
func Parse(data []byte) (*Config, error) {
	cfg := Default()
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks every invariant the engines rely on.
func (c *Config) Validate() error {
	u, err := url.Parse(c.Registry)
	if err != nil {
		return fmt.Errorf("config: invalid registry URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("config: registry must use http or https")
	}
	if u.Host == "" {
		return errors.New("config: registry URL has no host")
	}
	if c.CacheDir == "" {
		return errors.New("config: cache_dir must not be empty")
	}
	if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 600 {
		return errors.New("config: timeout_seconds must be between 1 and 600")
	}
	if c.UserAgent == "" {
		return errors.New("config: user_agent must not be empty")
	}
	w := c.Weights
	for name, v := range map[string]float64{
		"typosquat": w.Typosquat, "scripts": w.Scripts, "static": w.Static,
		"publisher": w.Publisher, "version_anomaly": w.VersionAnomaly,
		"integrity": w.Integrity, "dependency": w.Dependency,
	} {
		if v < 0 {
			return fmt.Errorf("config: weight %s must not be negative", name)
		}
	}
	p := c.Policy
	if p.WarnThreshold < 0 || p.WarnThreshold > 100 || p.BlockThreshold < 0 || p.BlockThreshold > 100 {
		return errors.New("config: policy thresholds must be between 0 and 100")
	}
	if p.WarnThreshold >= p.BlockThreshold {
		return errors.New("config: warn_threshold must be lower than block_threshold")
	}
	if p.StrictWarnThreshold < 0 || p.StrictWarnThreshold > 100 || p.StrictBlockThreshold < 0 || p.StrictBlockThreshold > 100 {
		return errors.New("config: strict thresholds must be between 0 and 100")
	}
	if p.StrictWarnThreshold >= p.StrictBlockThreshold {
		return errors.New("config: strict_warn_threshold must be lower than strict_block_threshold")
	}
	return nil
}
