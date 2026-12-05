// Author: Majid Mousavian Nezhadsadeghi

// Package testutil provides shared helpers for Dependency Guard tests.
package testutil

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"depguard/internal/npm"
)

// Registry is a fake npm registry for tests.
type Registry struct {
	Server   *httptest.Server
	mu       sync.Mutex
	pack     *npm.Packument
	tarballs map[string][]byte
	requests atomic.Int32
}

// NewRegistry starts a fake registry and registers cleanup.
func NewRegistry(t testing.TB) *Registry {
	t.Helper()
	r := &Registry{tarballs: map[string][]byte{}}
	r.Server = httptest.NewServer(http.HandlerFunc(r.handle))
	t.Cleanup(r.Server.Close)
	return r
}

// URL returns the registry base URL.
func (r *Registry) URL() string { return r.Server.URL }

// Requests returns the number of HTTP requests received.
func (r *Registry) Requests() int { return int(r.requests.Load()) }

// SetPackument installs the packument served for every package name.
func (r *Registry) SetPackument(p *npm.Packument) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pack = p
}

// SetTarball registers an artifact for a version.
func (r *Registry) SetTarball(version string, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tarballs[version] = data
}

func (r *Registry) handle(w http.ResponseWriter, req *http.Request) {
	r.requests.Add(1)
	r.mu.Lock()
	pack := r.pack
	tarballs := r.tarballs
	r.mu.Unlock()

	path := strings.TrimPrefix(req.URL.EscapedPath(), "/")
	if strings.HasPrefix(path, "tarball/") {
		parts := strings.SplitN(strings.TrimPrefix(path, "tarball/"), "/", 2)
		if len(parts) != 2 {
			http.Error(w, "bad tarball path", http.StatusBadRequest)
			return
		}
		data, ok := tarballs[parts[1]]
		if !ok {
			http.Error(w, "tarball not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
		return
	}
	if pack == nil {
		http.Error(w, "packument not configured", http.StatusNotFound)
		return
	}
	segments := strings.Split(path, "/")
	if len(segments) == 1 {
		writeJSON(w, pack)
		return
	}
	version := segments[len(segments)-1]
	meta, ok := pack.Versions[version]
	if !ok {
		http.Error(w, "version not found", http.StatusNotFound)
		return
	}
	writeJSON(w, meta)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// Packument builds a minimal packument with one version.
func Packument(name, version, tarballURL, integrity string, scripts map[string]string) *npm.Packument {
	meta := npm.VersionMetadata{
		Name: name, Version: version,
		Dist:    npm.Dist{Tarball: tarballURL, Integrity: integrity},
		Scripts: scripts,
	}
	return &npm.Packument{
		Name: name, DistTags: map[string]string{"latest": version},
		Versions: map[string]npm.VersionMetadata{version: meta},
		Time:     map[string]string{version: time.Now().UTC().Format(time.RFC3339)},
	}
}

// Tarball builds an in-memory npm tarball with package/ prefixed files.
func Tarball(t testing.TB, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		data := []byte(body)
		if err := tw.WriteHeader(&tar.Header{
			Name: "package/" + name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatalf("write header %s: %v", name, err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatalf("write file %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

// ManifestJSON renders a package.json document.
func ManifestJSON(t testing.TB, name, version string, scripts map[string]string) string {
	t.Helper()
	m := map[string]any{"name": name, "version": version}
	if scripts != nil {
		m["scripts"] = scripts
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return string(data)
}

// NpmStub creates a fake npm executable that records its arguments and
// returns the directory that must be prepended to PATH.
func NpmStub(t testing.TB, dir string) string {
	t.Helper()
	logPath := filepath.Join(dir, "npm-args.log")
	script := fmt.Sprintf("#!/bin/sh\n# Author: Majid Mousavian Nezhadsadeghi\nprintf '%%s\\n' \"$@\" > %q\nexit 0\n", logPath)
	bin := filepath.Join(dir, "npm")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatalf("write npm stub: %v", err)
	}
	return dir
}

// NpmStubArgs returns the recorded npm arguments.
func NpmStubArgs(t testing.TB, dir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "npm-args.log"))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}
