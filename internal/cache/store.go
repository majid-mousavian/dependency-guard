// Author: Majid Mousavian Nezhadsadeghi

// Package cache stores registry metadata, verified artifacts and integrity
// observations on the local filesystem.
//
// Every write is atomic (temporary file plus rename) and every read-modify-write
// sequence is protected by an advisory file lock so concurrent depguard
// processes cannot corrupt the store.
package cache

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"depguard/internal/npm"
)

// ErrCacheMiss reports that no usable entry exists.
var ErrCacheMiss = errors.New("cache entry not found")

// Store is a directory-backed cache.
type Store struct {
	dir string
	mu  sync.Mutex
}

// Open creates the cache directory if needed.
func Open(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("cache directory is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create cache directory: %w", err)
	}
	return &Store{dir: dir}, nil
}

// Dir returns the cache root.
func (s *Store) Dir() string { return s.dir }

func safeKey(name string) string {
	return strings.ReplaceAll(name, "/", "__")
}

// PackumentPath returns the metadata cache path for a package.
func (s *Store) PackumentPath(name string) string {
	return filepath.Join(s.dir, "registry", safeKey(name)+".json")
}

// TarballPath returns the cached artifact path for a package version.
func (s *Store) TarballPath(name, version string) string {
	return filepath.Join(s.dir, "tarballs", safeKey(name), version+".tgz")
}

// GetPackument returns a cached packument younger than ttl.
func (s *Store) GetPackument(name string, ttl time.Duration) (*npm.Packument, error) {
	path := s.PackumentPath(name)
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrCacheMiss
		}
		return nil, err
	}
	if ttl > 0 && time.Since(info.ModTime()) > ttl {
		return nil, ErrCacheMiss
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p npm.Packument
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("decode cached packument: %w", err)
	}
	return &p, nil
}

// PutPackument stores a packument atomically.
func (s *Store) PutPackument(name string, p *npm.Packument) error {
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.writeAtomic(s.PackumentPath(name), data)
}

// GetTarball returns the cached tarball path when it exists.
func (s *Store) GetTarball(name, version string) (string, error) {
	path := s.TarballPath(name, version)
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrCacheMiss
		}
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("cached tarball is not a regular file")
	}
	return path, nil
}

// PutTarball streams an artifact into the cache and returns its final path.
func (s *Store) PutTarball(name, version string, r io.Reader) (string, error) {
	path := s.TarballPath(name, version)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer func() {
		if tmpName != "" {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := io.Copy(tmp, r); err != nil {
		tmp.Close()
		return "", fmt.Errorf("store artifact: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return "", err
	}
	tmpName = ""
	return path, nil
}

// IntegrityEntry records every hash observed for a package version.
type IntegrityEntry struct {
	Integrity    string    `json:"integrity"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	Observations int       `json:"observations"`
}

// IntegrityReport summarises an observation.
type IntegrityReport struct {
	Previous     string
	Changed      bool
	FirstSeen    time.Time
	Observations int
}

type integrityFile struct {
	Entries map[string]IntegrityEntry `json:"entries"`
}

// ObserveIntegrity records a hash and reports whether the same name@version was
// previously seen with a different hash.
func (s *Store) ObserveIntegrity(name, version, integrity string) (IntegrityReport, error) {
	var rep IntegrityReport
	if integrity == "" {
		return rep, errors.New("integrity value is empty")
	}
	err := s.withLock("integrity.lock", func() error {
		var f integrityFile
		if err := s.readJSON(s.integrityPath(), &f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if f.Entries == nil {
			f.Entries = make(map[string]IntegrityEntry)
		}
		key := name + "@" + version
		entry, ok := f.Entries[key]
		if ok {
			rep.Previous = entry.Integrity
			rep.FirstSeen = entry.FirstSeen
			rep.Observations = entry.Observations
			if entry.Integrity != integrity {
				rep.Changed = true
			}
		}
		now := time.Now().UTC()
		if !ok {
			entry.FirstSeen = now
		}
		entry.Integrity = integrity
		entry.LastSeen = now
		entry.Observations++
		f.Entries[key] = entry
		return s.writeJSON(s.integrityPath(), f)
	})
	return rep, err
}

func (s *Store) integrityPath() string { return filepath.Join(s.dir, "integrity.json") }

// VerifiedEntry records an artifact that passed inspection and was installed.
type VerifiedEntry struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Integrity   string    `json:"integrity"`
	InstalledAt time.Time `json:"installed_at"`
}

type verifiedFile struct {
	Entries map[string]VerifiedEntry `json:"entries"`
}

// RecordVerified stores an install observation.
func (s *Store) RecordVerified(e VerifiedEntry) error {
	if e.InstalledAt.IsZero() {
		e.InstalledAt = time.Now().UTC()
	}
	return s.withLock("verified.lock", func() error {
		var f verifiedFile
		if err := s.readJSON(s.verifiedPath(), &f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if f.Entries == nil {
			f.Entries = make(map[string]VerifiedEntry)
		}
		f.Entries[e.Name+"@"+e.Version] = e
		return s.writeJSON(s.verifiedPath(), f)
	})
}

// Verified returns all recorded installations.
func (s *Store) Verified() (map[string]VerifiedEntry, error) {
	var f verifiedFile
	if err := s.readJSON(s.verifiedPath(), &f); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]VerifiedEntry{}, nil
		}
		return nil, err
	}
	if f.Entries == nil {
		f.Entries = map[string]VerifiedEntry{}
	}
	return f.Entries, nil
}

func (s *Store) verifiedPath() string { return filepath.Join(s.dir, "verified.json") }

func (s *Store) withLock(name string, fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lockPath := filepath.Join(s.dir, name)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("acquire cache lock: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:errcheck
	return fn()
}

func (s *Store) readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, v)
}

func (s *Store) writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return s.writeAtomic(path, data)
}

func (s *Store) writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if tmpName != "" {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	tmpName = ""
	return nil
}
