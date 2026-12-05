// Author: Majid Mousavian Nezhadsadeghi
package security

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name     string
	body     string
	typeflag byte
	linkname string
	size     int64
}

func buildTar(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		size := e.size
		if size == 0 {
			size = int64(len(e.body))
		}
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Size: size, Typeflag: e.typeflag}
		if hdr.Typeflag == 0 {
			hdr.Typeflag = tar.TypeReg
		}
		if e.linkname != "" {
			hdr.Linkname = e.linkname
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("header %s: %v", e.name, err)
		}
		if e.body != "" {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("body %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractValid(t *testing.T) {
	data := buildTar(t, []entry{
		{name: "package/", typeflag: tar.TypeDir},
		{name: "package/index.js", body: "console.log(1)\n"},
		{name: "package/package.json", body: `{"name":"x"}`},
	})
	dest := t.TempDir()
	stats, err := ExtractTarGz(context.Background(), bytes.NewReader(data), dest, DefaultLimits())
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if stats.Files != 2 {
		t.Fatalf("files = %d", stats.Files)
	}
	body, err := os.ReadFile(filepath.Join(dest, "package", "index.js"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(body)) != "console.log(1)" {
		t.Fatalf("body = %q", body)
	}
}

func TestExtractRejectsTraversal(t *testing.T) {
	data := buildTar(t, []entry{{name: "../evil.txt", body: "x"}})
	if _, err := ExtractTarGz(context.Background(), bytes.NewReader(data), t.TempDir(), DefaultLimits()); !errors.Is(err, ErrPathTraversal) {
		t.Fatalf("expected ErrPathTraversal, got %v", err)
	}
}

func TestExtractRejectsAbsolute(t *testing.T) {
	data := buildTar(t, []entry{{name: "/etc/passwd", body: "x"}})
	if _, err := ExtractTarGz(context.Background(), bytes.NewReader(data), t.TempDir(), DefaultLimits()); !errors.Is(err, ErrPathTraversal) {
		t.Fatalf("expected ErrPathTraversal, got %v", err)
	}
}

func TestExtractRejectsBackslash(t *testing.T) {
	if _, err := SafeRelPath("a\\b.txt", 10); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath, got %v", err)
	}
}

func TestExtractRejectsSymlink(t *testing.T) {
	data := buildTar(t, []entry{{name: "package/link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}})
	if _, err := ExtractTarGz(context.Background(), bytes.NewReader(data), t.TempDir(), DefaultLimits()); !errors.Is(err, ErrLinkUnsupported) {
		t.Fatalf("expected ErrLinkUnsupported, got %v", err)
	}
}

func TestExtractRejectsTooManyEntries(t *testing.T) {
	data := buildTar(t, []entry{
		{name: "a", body: "1"},
		{name: "b", body: "2"},
	})
	lim := DefaultLimits()
	lim.MaxEntries = 1
	if _, err := ExtractTarGz(context.Background(), bytes.NewReader(data), t.TempDir(), lim); !errors.Is(err, ErrTooManyFiles) {
		t.Fatalf("expected ErrTooManyFiles, got %v", err)
	}
}

func TestExtractRejectsLargeFile(t *testing.T) {
	data := buildTar(t, []entry{{name: "a", body: strings.Repeat("x", 100)}})
	lim := DefaultLimits()
	lim.MaxFileBytes = 10
	if _, err := ExtractTarGz(context.Background(), bytes.NewReader(data), t.TempDir(), lim); !errors.Is(err, ErrFileTooBig) {
		t.Fatalf("expected ErrFileTooBig, got %v", err)
	}
}

func TestExtractRejectsArchiveBomb(t *testing.T) {
	data := buildTar(t, []entry{{name: "a", body: strings.Repeat("x", 100)}})
	lim := DefaultLimits()
	lim.MaxArchiveBytes = 50
	if _, err := ExtractTarGz(context.Background(), bytes.NewReader(data), t.TempDir(), lim); !errors.Is(err, ErrArchiveTooBig) {
		t.Fatalf("expected ErrArchiveTooBig, got %v", err)
	}
}

func TestExtractRejectsDeepPaths(t *testing.T) {
	data := buildTar(t, []entry{{name: "a/b/c/d/e.txt", body: "x"}})
	lim := DefaultLimits()
	lim.MaxDepth = 3
	if _, err := ExtractTarGz(context.Background(), bytes.NewReader(data), t.TempDir(), lim); !errors.Is(err, ErrDepthExceeded) {
		t.Fatalf("expected ErrDepthExceeded, got %v", err)
	}
}

func TestExtractTarGzFile(t *testing.T) {
	data := buildTar(t, []entry{
		{name: "package/index.js", body: "hello"},
		{name: "package/other.js", body: "other"},
	})
	got, err := ExtractTarGzFile(context.Background(), bytes.NewReader(data), "package/index.js", DefaultLimits())
	if err != nil {
		t.Fatalf("extract file: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("got %q", got)
	}
}

func TestSafeRelPath(t *testing.T) {
	valid := map[string]string{
		"package/index.js": "package/index.js",
		"./a.js":           "a.js",
		"a/./b.js":         "a/b.js",
	}
	for in, want := range valid {
		got, err := SafeRelPath(in, 32)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got != want {
			t.Fatalf("%q = %q, want %q", in, got, want)
		}
	}
	invalid := []string{"", "..", "../x", "a/../../b", "/abs", "a\\b", "a\x00b"}
	for _, in := range invalid {
		if _, err := SafeRelPath(in, 32); err == nil {
			t.Fatalf("%q should be rejected", in)
		}
	}
}

func FuzzSafeRelPath(f *testing.F) {
	f.Add("package/index.js")
	f.Add("../etc/passwd")
	f.Add("/bin/sh")
	f.Add("a\\b")
	f.Add("a\x00b")
	f.Fuzz(func(t *testing.T, name string) {
		p, err := SafeRelPath(name, 32)
		if err != nil {
			return
		}
		if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "../") || p == ".." {
			t.Fatalf("unsafe path accepted: %q -> %q", name, p)
		}
	})
}
