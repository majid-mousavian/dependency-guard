// Author: Majid Mousavian Nezhadsadeghi
package security

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func simpleTar() []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "package/", Typeflag: tar.TypeDir})
	_ = tw.WriteHeader(&tar.Header{Name: "package/index.js", Size: 7, Typeflag: tar.TypeReg, Mode: 0o644})
	_, _ = tw.Write([]byte("module "))
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func FuzzExtractArchive(f *testing.F) {
	f.Add(simpleTar())
	f.Add([]byte("not a tarball"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		lim := Limits{MaxArchiveBytes: 1 << 20, MaxFileBytes: 1 << 20, MaxEntries: 100, MaxDepth: 10}
		_, _ = ExtractTarGz(context.Background(), bytes.NewReader(data), dir, lim)
		// Whatever happened, no extracted path may escape the destination and
		// no symlink may have been created.
		root, err := filepath.EvalSymlinks(dir)
		if err != nil {
			t.Fatal(err)
		}
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				t.Fatalf("symlink created: %s", path)
			}
			if !strings.HasPrefix(path, root) {
				t.Fatalf("path escaped: %s", path)
			}
			return nil
		})
	})
}

func FuzzSafeRelPathLimits(f *testing.F) {
	f.Add("a/b/c", 2)
	f.Add("a", 1)
	f.Add("../../etc", 5)
	f.Fuzz(func(t *testing.T, name string, depth int) {
		p, err := SafeRelPath(name, depth)
		if err != nil {
			return
		}
		if depth > 0 && strings.Count(p, "/")+1 > depth {
			t.Fatalf("depth %d accepted %q", depth, p)
		}
	})
}
