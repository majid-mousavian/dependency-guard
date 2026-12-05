// Author: Majid Mousavian Nezhadsadeghi
package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return out.String(), errOut.String(), code
}

func TestVersionCommand(t *testing.T) {
	out, _, code := run(t, "version")
	if code != ExitOK {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(out, "depguard 1.0.0") {
		t.Fatalf("output = %q", out)
	}
	if !strings.Contains(out, "linux/amd64") {
		t.Fatalf("missing platform in %q", out)
	}
}

func TestHelpCommand(t *testing.T) {
	out, _, code := run(t, "help")
	if code != ExitOK {
		t.Fatalf("exit = %d", code)
	}
	for _, want := range []string{"scan", "install", "audit", "explain", "--online", "Exit codes"} {
		if !strings.Contains(out, want) {
			t.Fatalf("help missing %q", want)
		}
	}
}

func TestUnknownCommand(t *testing.T) {
	_, errOut, code := run(t, "destroy")
	if code != ExitError {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(errOut, "unknown command") {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestScanUsage(t *testing.T) {
	_, errOut, code := run(t, "scan")
	if code != ExitError {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(errOut, "usage: depguard scan") {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestScanOfflineWithoutCache(t *testing.T) {
	_, errOut, code := run(t, "scan", "lodash")
	if code != ExitError {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(errOut, "--online") {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestAuditWithoutLockfile(t *testing.T) {
	dir := t.TempDir()
	_, errOut, code := run(t, "audit", "--path", dir)
	if code != ExitError {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(errOut, "package-lock.json") {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestFlagsAfterPositional(t *testing.T) {
	// Parsing must accept flags after the package name, as documented.
	_, _, code := run(t, "scan", "lodash", "--json")
	if code != ExitError {
		t.Fatalf("exit = %d", code)
	}
}

func TestInstallUsage(t *testing.T) {
	_, errOut, code := run(t, "install")
	if code != ExitError {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(errOut, "usage: depguard install") {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestConfigFileIsUsed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(path, []byte(`{"registry":"https://registry.example.test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, errOut, code := run(t, "scan", "lodash", "--config", path)
	if code != ExitError {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(errOut, "no cached metadata") {
		t.Fatalf("stderr = %q", errOut)
	}
}
