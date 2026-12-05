// Author: Majid Mousavian Nezhadsadeghi

// Package cli implements the depguard command line interface.
//
// Exit codes:
//
//	0  success, package allowed
//	1  completed with warnings
//	2  blocked by policy
//	3  runtime or usage error
//	130 interrupted
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"depguard/internal/audit"
	"depguard/internal/cache"
	"depguard/internal/config"
	"depguard/internal/enforcement"
	"depguard/internal/report"
	"depguard/internal/scan"
	"depguard/internal/version"
)

// Exit codes.
const (
	ExitOK          = 0
	ExitWarn        = 1
	ExitBlock       = 2
	ExitError       = 3
	ExitInterrupted = 130
)

type flags struct {
	config      string
	registry    string
	timeout     int
	online      bool
	json        bool
	noColor     bool
	strict      bool
	allowScript bool
	dryRun      bool
	path        string
}

var valueFlags = map[string]bool{
	"config": true, "registry": true, "timeout": true, "path": true,
}

// Run executes the CLI and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(args) == 0 {
		usage(stderr)
		return ExitError
	}
	switch args[0] {
	case "version", "--version", "-v":
		return cmdVersion(stdout)
	case "help", "--help", "-h":
		usage(stdout)
		return ExitOK
	case "scan":
		return cmdScan(ctx, args[1:], stdout, stderr)
	case "install":
		return cmdInstall(ctx, args[1:], stdout, stderr)
	case "audit":
		return cmdAudit(ctx, args[1:], stdout, stderr)
	case "explain":
		return cmdExplain(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "depguard: unknown command %q\n\n", args[0])
		usage(stderr)
		return ExitError
	}
}

func cmdVersion(out io.Writer) int {
	fmt.Fprintf(out, "depguard %s\n", version.Version)
	fmt.Fprintf(out, "commit      %s\n", version.Commit)
	fmt.Fprintf(out, "build date  %s\n", version.BuildDate)
	fmt.Fprintf(out, "go version  %s\n", runtime.Version())
	fmt.Fprintf(out, "platform    %s/%s\n", runtime.GOOS, runtime.GOARCH)
	return ExitOK
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Dependency Guard - local software supply chain security enforcement

Usage:
  depguard <command> [arguments]

Commands:
  scan <package>      Analyse a package without executing its code.
  install <package>   Analyse first, then install with lifecycle scripts disabled.
  audit               Audit the dependency tree in the current directory.
  explain <package>   Re-assess a cached package and print the decision reasons.
  version             Show version, build and runtime information.
  help                Show this help.

Flags:
  --online            Allow registry requests. Offline is the default.
  --strict            Use the strict policy thresholds.
  --json              Print machine readable JSON.
  --no-color          Disable coloured output.
  --config <file>     Load a configuration file.
  --registry <url>    Override the npm registry.
  --timeout <sec>     Registry and command timeout in seconds.
  --path <dir>        Project directory used by audit.
  --allow-scripts     install only: run approved lifecycle scripts.
  --dry-run           install only: analyse without installing.

Exit codes:
  0 allowed, 1 warning, 2 blocked, 3 error, 130 interrupted

Privacy:
  Without --online, depguard performs no network requests at all and sends no
  telemetry. Online requests go directly to the configured registry.

Author: Majid Mousavian Nezhadsadeghi
`)
}

func newFlagSet(name string, stderr io.Writer) (*flag.FlagSet, *flags) {
	fl := &flags{}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&fl.config, "config", "", "configuration file")
	fs.StringVar(&fl.registry, "registry", "", "npm registry URL")
	fs.IntVar(&fl.timeout, "timeout", 0, "timeout in seconds")
	fs.BoolVar(&fl.online, "online", false, "allow registry requests")
	fs.BoolVar(&fl.json, "json", false, "JSON output")
	fs.BoolVar(&fl.noColor, "no-color", false, "disable colours")
	fs.BoolVar(&fl.strict, "strict", false, "strict policy")
	fs.BoolVar(&fl.allowScript, "allow-scripts", false, "allow approved install scripts")
	fs.BoolVar(&fl.dryRun, "dry-run", false, "analyse without installing")
	fs.StringVar(&fl.path, "path", "", "project directory")
	return fs, fl
}

// reorder moves flags before positionals so flags may appear anywhere.
func reorder(args []string) []string {
	var flagsPart, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if len(a) > 1 && strings.HasPrefix(a, "-") {
			flagsPart = append(flagsPart, a)
			name := strings.TrimLeft(a, "-")
			if idx := strings.IndexByte(name, '='); idx >= 0 {
				continue
			}
			if valueFlags[name] && i+1 < len(args) {
				i++
				flagsPart = append(flagsPart, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	return append(flagsPart, positional...)
}

func parse(fs *flag.FlagSet, args []string) error {
	return fs.Parse(reorder(args))
}

func (f *flags) apply(cfg *config.Config) error {
	if f.registry != "" {
		cfg.Registry = strings.TrimRight(f.registry, "/")
	}
	if f.timeout > 0 {
		cfg.TimeoutSeconds = f.timeout
	}
	return cfg.Validate()
}

func (f *flags) mode() string {
	if f.online {
		return "online"
	}
	return "offline"
}

func openCache(cfg *config.Config) (*cache.Store, error) {
	return cache.Open(cfg.CacheDir)
}

func printJSON(out io.Writer, v any) error {
	data, err := report.JSON(v)
	if err != nil {
		return err
	}
	_, err = out.Write(append(data, '\n'))
	return err
}

func exitForDecision(decision string) int {
	switch decision {
	case report.DecisionBlock:
		return ExitBlock
	case report.DecisionWarn:
		return ExitWarn
	default:
		return ExitOK
	}
}

func fail(err error, stderr io.Writer) int {
	fmt.Fprintf(stderr, "depguard: %v\n", err)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return ExitInterrupted
	}
	return ExitError
}

func cmdScan(ctx context.Context, args []string, out, errw io.Writer) int {
	fs, fl := newFlagSet("scan", errw)
	if err := parse(fs, args); err != nil {
		return ExitError
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(errw, "usage: depguard scan <package>")
		return ExitError
	}
	spec := fs.Arg(0)
	cfg, err := config.Load(fl.config)
	if err != nil {
		return fail(err, errw)
	}
	if err := fl.apply(cfg); err != nil {
		return fail(err, errw)
	}
	store, err := openCache(cfg)
	if err != nil {
		return fail(err, errw)
	}
	sc, err := scan.New(cfg, store, fl.online)
	if err != nil {
		return fail(err, errw)
	}
	res, err := sc.Scan(ctx, spec, scan.Options{Online: fl.online, Strict: fl.strict})
	if err != nil {
		return fail(err, errw)
	}
	rep := res.Report(fl.mode())
	rep.Registry = cfg.Registry
	if fl.json {
		if err := printJSON(out, rep); err != nil {
			return fail(err, errw)
		}
	} else {
		fmt.Fprint(out, report.ScanText(rep, useColor(fl.noColor, out)))
	}
	return exitForDecision(rep.Decision)
}

func cmdInstall(ctx context.Context, args []string, out, errw io.Writer) int {
	fs, fl := newFlagSet("install", errw)
	if err := parse(fs, args); err != nil {
		return ExitError
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(errw, "usage: depguard install <package>")
		return ExitError
	}
	spec := fs.Arg(0)
	cfg, err := config.Load(fl.config)
	if err != nil {
		return fail(err, errw)
	}
	if err := fl.apply(cfg); err != nil {
		return fail(err, errw)
	}
	store, err := openCache(cfg)
	if err != nil {
		return fail(err, errw)
	}
	sc, err := scan.New(cfg, store, fl.online)
	if err != nil {
		return fail(err, errw)
	}
	dir := fl.path
	if dir == "" {
		dir, _ = os.Getwd()
	}
	installer := &enforcement.Installer{Scanner: sc, Config: cfg, Cache: store, Stdout: out, Stderr: errw}
	rep, err := installer.Install(ctx, spec, enforcement.Options{
		Strict: fl.strict, AllowScripts: fl.allowScript, DryRun: fl.dryRun,
		Online: fl.online, Directory: dir, Registry: cfg.Registry,
	})
	if err != nil {
		return fail(err, errw)
	}
	if fl.json {
		if err := printJSON(out, rep); err != nil {
			return fail(err, errw)
		}
	} else {
		fmt.Fprint(out, report.ScanText(rep, useColor(fl.noColor, out)))
	}
	return exitForDecision(rep.Decision)
}

func cmdAudit(ctx context.Context, args []string, out, errw io.Writer) int {
	fs, fl := newFlagSet("audit", errw)
	if err := parse(fs, args); err != nil {
		return ExitError
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(errw, "usage: depguard audit [--path <dir>]")
		return ExitError
	}
	cfg, err := config.Load(fl.config)
	if err != nil {
		return fail(err, errw)
	}
	if err := fl.apply(cfg); err != nil {
		return fail(err, errw)
	}
	store, err := openCache(cfg)
	if err != nil {
		return fail(err, errw)
	}
	auditor, err := audit.New(cfg, store)
	if err != nil {
		return fail(err, errw)
	}
	dir := fl.path
	if dir == "" {
		dir, _ = os.Getwd()
	}
	rep, err := auditor.Audit(ctx, dir, audit.Options{Online: fl.online, Strict: fl.strict})
	if err != nil {
		return fail(err, errw)
	}
	if fl.json {
		if err := printJSON(out, rep); err != nil {
			return fail(err, errw)
		}
	} else {
		fmt.Fprint(out, report.AuditText(rep, useColor(fl.noColor, out)))
	}
	switch {
	case rep.Blocked > 0:
		return ExitBlock
	case rep.Warned > 0:
		return ExitWarn
	default:
		return ExitOK
	}
}

func cmdExplain(ctx context.Context, args []string, out, errw io.Writer) int {
	fs, fl := newFlagSet("explain", errw)
	if err := parse(fs, args); err != nil {
		return ExitError
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(errw, "usage: depguard explain <package>")
		return ExitError
	}
	cfg, err := config.Load(fl.config)
	if err != nil {
		return fail(err, errw)
	}
	if err := fl.apply(cfg); err != nil {
		return fail(err, errw)
	}
	store, err := openCache(cfg)
	if err != nil {
		return fail(err, errw)
	}
	sc, err := scan.New(cfg, store, false)
	if err != nil {
		return fail(err, errw)
	}
	res, err := sc.Scan(ctx, fs.Arg(0), scan.Options{Online: false, Strict: fl.strict})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return ExitInterrupted
		}
		return fail(fmt.Errorf("%v (run 'depguard scan %s --online' once to populate the local cache)", err, fs.Arg(0)), errw)
	}
	rep := res.Report("offline")
	rep.Registry = cfg.Registry
	if fl.json {
		if err := printJSON(out, rep); err != nil {
			return fail(err, errw)
		}
	} else {
		fmt.Fprint(out, report.ScanText(rep, useColor(fl.noColor, out)))
	}
	return exitForDecision(rep.Decision)
}

func useColor(noColor bool, w io.Writer) bool {
	if noColor {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
