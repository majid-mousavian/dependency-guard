// Author: Majid Mousavian Nezhadsadeghi

// Package security contains the defensive primitives used when handling
// untrusted archives: path validation, extraction limits and bomb protection.
package security

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Errors returned for unsafe archive content.
var (
	ErrPathTraversal   = errors.New("archive path escapes the destination")
	ErrUnsafePath      = errors.New("archive path contains unsafe characters")
	ErrArchiveTooBig   = errors.New("archive exceeds the configured size limit")
	ErrTooManyFiles    = errors.New("archive contains too many entries")
	ErrFileTooBig      = errors.New("archive entry exceeds the configured file size limit")
	ErrLinkUnsupported = errors.New("archive contains a link entry, which is not allowed")
	ErrDepthExceeded   = errors.New("archive nesting depth exceeds the limit")
)

// Limits bounds resource consumption during extraction and analysis.
type Limits struct {
	MaxArchiveBytes int64
	MaxFileBytes    int64
	MaxEntries      int
	MaxDepth        int
}

// DefaultLimits returns conservative defaults for npm artifacts.
func DefaultLimits() Limits {
	return Limits{
		MaxArchiveBytes: 256 << 20,
		MaxFileBytes:    32 << 20,
		MaxEntries:      20000,
		MaxDepth:        32,
	}
}

// Stats reports what an extraction consumed.
type Stats struct {
	Entries int64
	Files   int64
	Dirs    int64
	Bytes   int64
	Skipped int64
}

// SafeRelPath validates an archive member name and returns a cleaned relative
// path. Absolute paths, traversal segments, backslashes and NUL bytes are
// rejected.
func SafeRelPath(name string, maxDepth int) (string, error) {
	if name == "" {
		return "", ErrUnsafePath
	}
	if strings.ContainsRune(name, 0x00) {
		return "", ErrUnsafePath
	}
	if strings.Contains(name, "\\") {
		return "", ErrUnsafePath
	}
	if strings.HasPrefix(name, "/") {
		return "", ErrPathTraversal
	}
	cleaned := path.Clean(name)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", ErrPathTraversal
	}
	depth := strings.Count(cleaned, "/") + 1
	if maxDepth > 0 && depth > maxDepth {
		return "", ErrDepthExceeded
	}
	return cleaned, nil
}

// ExtractTarGz safely extracts a gzipped tar archive into dest.
//
// No entry is ever allowed to escape dest, link entries are rejected, and the
// total decompressed size plus entry count are capped.
func ExtractTarGz(ctx context.Context, r io.Reader, dest string, lim Limits) (*Stats, error) {
	if lim.MaxArchiveBytes <= 0 || lim.MaxFileBytes <= 0 || lim.MaxEntries <= 0 {
		lim = DefaultLimits()
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("open gzip stream: %w", err)
	}
	defer gz.Close()

	destAbs, err := filepath.Abs(dest)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(destAbs, 0o755); err != nil {
		return nil, err
	}

	stats := &Stats{}
	tr := tar.NewReader(gz)
	remaining := lim.MaxArchiveBytes
	for {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return stats, fmt.Errorf("read archive entry: %w", err)
		}
		stats.Entries++
		if stats.Entries > int64(lim.MaxEntries) {
			return stats, ErrTooManyFiles
		}
		rel, err := SafeRelPath(header.Name, lim.MaxDepth)
		if err != nil {
			return stats, fmt.Errorf("entry %q: %w", header.Name, err)
		}
		target := filepath.Join(destAbs, filepath.FromSlash(rel))
		if !strings.HasPrefix(filepath.Clean(target), destAbs+string(os.PathSeparator)) {
			return stats, ErrPathTraversal
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return stats, err
			}
			stats.Dirs++
		case tar.TypeReg:
			if header.Size > lim.MaxFileBytes {
				return stats, fmt.Errorf("entry %q: %w", header.Name, ErrFileTooBig)
			}
			if header.Size > remaining {
				return stats, ErrArchiveTooBig
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return stats, err
			}
			written, err := writeLimited(target, tr, header.Size)
			if err != nil {
				return stats, fmt.Errorf("entry %q: %w", header.Name, err)
			}
			remaining -= written
			stats.Bytes += written
			stats.Files++
		case tar.TypeSymlink, tar.TypeLink:
			return stats, fmt.Errorf("entry %q: %w", header.Name, ErrLinkUnsupported)
		default:
			stats.Skipped++
		}
	}
	return stats, nil
}

func writeLimited(target string, r io.Reader, size int64) (int64, error) {
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n, err := io.CopyN(f, r, size)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, err
	}
	return n, f.Close()
}

// ExtractTarGzFile extracts a single regular file entry by exact name.
func ExtractTarGzFile(ctx context.Context, r io.Reader, name string, lim Limits) ([]byte, error) {
	if lim.MaxFileBytes <= 0 {
		lim = DefaultLimits()
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("open gzip stream: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("file not found in archive")
		}
		if err != nil {
			return nil, fmt.Errorf("read archive entry: %w", err)
		}
		if header.Typeflag != tar.TypeReg || path.Clean(header.Name) != path.Clean(name) {
			continue
		}
		if header.Size > lim.MaxFileBytes {
			return nil, ErrFileTooBig
		}
		data, err := io.ReadAll(io.LimitReader(tr, lim.MaxFileBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > lim.MaxFileBytes {
			return nil, ErrFileTooBig
		}
		return data, nil
	}
}
