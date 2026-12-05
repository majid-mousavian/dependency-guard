// Author: Majid Mousavian Nezhadsadeghi
package cache

import (
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"depguard/internal/npm"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open cache: %v", err)
	}
	return s
}

func TestPackumentRoundTrip(t *testing.T) {
	s := open(t)
	p := &npm.Packument{Name: "demo", DistTags: map[string]string{"latest": "1.0.0"}}
	if err := s.PutPackument("demo", p); err != nil {
		t.Fatalf("put: %v", err)
	}
	got, err := s.GetPackument("demo", time.Hour)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Name != "demo" || got.DistTags["latest"] != "1.0.0" {
		t.Fatalf("packument = %+v", got)
	}
}

func TestPackumentTTL(t *testing.T) {
	s := open(t)
	p := &npm.Packument{Name: "demo"}
	if err := s.PutPackument("demo", p); err != nil {
		t.Fatal(err)
	}
	path := s.PackumentPath("demo")
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPackument("demo", time.Hour); !errors.Is(err, ErrCacheMiss) {
		t.Fatalf("expected ErrCacheMiss for an expired entry, got %v", err)
	}
}

func TestPackumentMissing(t *testing.T) {
	s := open(t)
	if _, err := s.GetPackument("ghost", time.Hour); !errors.Is(err, ErrCacheMiss) {
		t.Fatalf("expected ErrCacheMiss, got %v", err)
	}
}

func TestIntegrityObservation(t *testing.T) {
	s := open(t)
	rep, err := s.ObserveIntegrity("demo", "1.0.0", "sha512-a")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Changed || rep.Previous != "" {
		t.Fatalf("first observation = %+v", rep)
	}
	rep, err = s.ObserveIntegrity("demo", "1.0.0", "sha512-a")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Changed {
		t.Fatalf("same hash reported a change: %+v", rep)
	}
	rep, err = s.ObserveIntegrity("demo", "1.0.0", "sha512-b")
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Changed || rep.Previous != "sha512-a" {
		t.Fatalf("changed hash = %+v", rep)
	}
}

func TestObserveIntegrityRejectsEmpty(t *testing.T) {
	s := open(t)
	if _, err := s.ObserveIntegrity("demo", "1.0.0", ""); err == nil {
		t.Fatal("empty integrity must fail")
	}
}

func TestVerifiedRoundTrip(t *testing.T) {
	s := open(t)
	if err := s.RecordVerified(VerifiedEntry{Name: "demo", Version: "1.0.0", Integrity: "sha512-a"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Verified()
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := got["demo@1.0.0"]
	if !ok || entry.Integrity != "sha512-a" {
		t.Fatalf("verified = %+v", got)
	}
}

func TestTarballRoundTrip(t *testing.T) {
	s := open(t)
	path, err := s.PutTarball("demo", "1.0.0", strings.NewReader("artifact"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(path, "1.0.0.tgz") {
		t.Fatalf("path = %q", path)
	}
	got, err := s.GetTarball("demo", "1.0.0")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got != path {
		t.Fatalf("path = %q, want %q", got, path)
	}
}

func TestConcurrentIntegrityWrites(t *testing.T) {
	s := open(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			value := "sha512-" + strings.Repeat("a", i%3+1)
			if _, err := s.ObserveIntegrity("demo", "1.0.0", value); err != nil {
				t.Errorf("observe: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if _, err := s.ObserveIntegrity("demo", "1.0.0", "sha512-final"); err != nil {
		t.Fatalf("store corrupted: %v", err)
	}
}
