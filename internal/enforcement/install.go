// Author: Majid Mousavian Nezhadsadeghi

// Package enforcement implements the installation gate.
//
// The gate analyses the exact artifact first and only then invokes npm, always
// with lifecycle scripts disabled. Scripts run only when the operator passes
// --allow-scripts and the package is explicitly allow-listed for scripts.
package enforcement

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"depguard/internal/cache"
	"depguard/internal/config"
	"depguard/internal/policy"
	"depguard/internal/report"
	"depguard/internal/scan"
)

// Options controls an installation.
type Options struct {
	Strict       bool
	AllowScripts bool
	DryRun       bool
	Online       bool
	Directory    string
	Registry     string
}

// Installer runs the controlled installation workflow.
type Installer struct {
	Scanner *scan.Scanner
	Config  *config.Config
	Cache   *cache.Store
	Stdout  io.Writer
	Stderr  io.Writer
}

// Errors reported by the installer.
var (
	ErrNpmNotFound = errors.New("npm executable not found in PATH")
)

// Install analyses a package and, when policy allows, installs it without
// executing lifecycle scripts.
func (i *Installer) Install(ctx context.Context, spec string, opts Options) (*report.ScanReport, error) {
	res, err := i.Scanner.Scan(ctx, spec, scan.Options{Online: opts.Online, Strict: opts.Strict})
	if err != nil {
		return nil, err
	}
	mode := "offline"
	if opts.Online {
		mode = "online"
	}
	rep := res.Report(mode)
	rep.Registry = registryLabel(i.Config.Registry, opts.Online)
	if opts.DryRun {
		rep.Notes = append(rep.Notes, "dry run: no installation was performed")
		return rep, nil
	}
	if res.Decision.Action == report.DecisionBlock {
		return rep, nil
	}

	dir := opts.Directory
	if dir == "" {
		dir, _ = os.Getwd()
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return rep, fmt.Errorf("create project directory: %w", err)
	}
	if err := i.runNpmInstall(ctx, res.Resolved.Name, res.Resolved.Version, dir, opts); err != nil {
		return rep, err
	}
	rep.Installed = true

	installed := readInstalledVersion(dir, res.Resolved.Name)
	if installed != "" && installed != res.Resolved.Version {
		rep.Notes = append(rep.Notes, fmt.Sprintf("installed version %s differs from the analysed version %s", installed, res.Resolved.Version))
	}

	if opts.AllowScripts {
		allowed := policy.New(i.Config.Policy, opts.Strict).ScriptsAllowed(res.Resolved.Name, res.ScriptFindings)
		if !allowed {
			rep.Notes = append(rep.Notes, "lifecycle scripts were not executed: policy does not allow scripts for this package")
		} else if err := i.runNpmRebuild(ctx, res.Resolved.Name, dir, opts); err != nil {
			rep.Notes = append(rep.Notes, fmt.Sprintf("lifecycle script execution failed: %v", err))
		} else {
			rep.ScriptsExecuted = true
			rep.Notes = append(rep.Notes, "lifecycle scripts were executed after explicit --allow-scripts and policy approval")
		}
	} else {
		rep.Notes = append(rep.Notes, "lifecycle scripts were skipped (--ignore-scripts); pass --allow-scripts only after review")
	}

	if err := i.Cache.RecordVerified(cache.VerifiedEntry{
		Name: res.Resolved.Name, Version: res.Resolved.Version, Integrity: res.Resolved.Integrity,
	}); err != nil {
		rep.Notes = append(rep.Notes, fmt.Sprintf("could not record the verified install: %v", err))
	}
	return rep, nil
}

func (i *Installer) runNpmInstall(ctx context.Context, name, pkgVersion, dir string, opts Options) error {
	if !versionRE.MatchString(pkgVersion) {
		return fmt.Errorf("refusing to install a non-semver version %q", pkgVersion)
	}
	args := []string{
		"install", name + "@" + pkgVersion,
		"--ignore-scripts", "--no-audit", "--no-fund", "--save-exact",
	}
	if opts.Registry != "" {
		args = append(args, "--registry="+opts.Registry)
	} else if i.Config.Registry != "" && i.Config.Registry != "https://registry.npmjs.org" {
		args = append(args, "--registry="+i.Config.Registry)
	}
	if !opts.Online {
		args = append(args, "--offline", "--prefer-offline")
	}
	cmd, cancel, err := i.npmCommand(ctx, args, dir)
	if err != nil {
		return err
	}
	defer cancel()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("npm install failed: %w\n%s", err, sanitizeOutput(out))
	}
	return nil
}

func (i *Installer) runNpmRebuild(ctx context.Context, name, dir string, opts Options) error {
	args := []string{"rebuild", name}
	if opts.Registry != "" {
		args = append(args, "--registry="+opts.Registry)
	}
	cmd, cancel, err := i.npmCommand(ctx, args, dir)
	if err != nil {
		return err
	}
	defer cancel()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("npm rebuild failed: %w\n%s", err, sanitizeOutput(out))
	}
	return nil
}

func (i *Installer) npmCommand(ctx context.Context, args []string, dir string) (*exec.Cmd, context.CancelFunc, error) {
	bin, err := exec.LookPath("npm")
	if err != nil {
		return nil, nil, ErrNpmNotFound
	}
	timeout := i.Config.Timeout() * 10
	if timeout > 15*time.Minute {
		timeout = 15 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "npm_config_update_notifier=false", "npm_config_fund=false")
	// Never inherit stdin from the terminal.
	cmd.Stdin = nil
	return cmd, cancel, nil
}

func readInstalledVersion(dir, name string) string {
	rel := filepath.Join("node_modules", filepath.FromSlash(name), "package.json")
	data, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		return ""
	}
	var m struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return ""
	}
	return m.Version
}

func sanitizeOutput(out []byte) string {
	text := strings.TrimSpace(string(out))
	if len(text) > 4000 {
		text = text[:4000] + "..."
	}
	return text
}

func registryLabel(cfgRegistry string, online bool) string {
	if online {
		return cfgRegistry + " (online)"
	}
	return cfgRegistry + " (offline)"
}

// versionRE is the strict version shape accepted on the npm command line.
var versionRE = regexp.MustCompile(`^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
