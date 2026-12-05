// Author: Majid Mousavian Nezhadsadeghi
package integrity

import (
	"errors"
	"testing"
)

func TestSHA512RoundTrip(t *testing.T) {
	data := []byte("dependency guard")
	value := SHA512B64(data)
	algo, err := Verify(data, value)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if algo != "sha512" {
		t.Fatalf("algo = %q", algo)
	}
}

func TestVerifyMismatch(t *testing.T) {
	value := SHA512B64([]byte("original"))
	if _, err := Verify([]byte("tampered"), value); !errors.Is(err, ErrNoMatch) {
		t.Fatalf("expected ErrNoMatch, got %v", err)
	}
}

func TestVerifyEmpty(t *testing.T) {
	if _, err := Verify([]byte("x"), ""); !errors.Is(err, ErrNoIntegrity) {
		t.Fatalf("expected ErrNoIntegrity, got %v", err)
	}
}

func TestParseMultiHash(t *testing.T) {
	a := SHA512B64([]byte("x"))
	b := "sha256-" + mustB64("x", "sha256")
	hashes, err := Parse(a + " " + b)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(hashes) != 2 {
		t.Fatalf("hashes = %v", hashes)
	}
}

func TestParseInvalid(t *testing.T) {
	bad := []string{"sha512", "md5-abc", "sha512-not-base64!!", "plain"}
	for _, s := range bad {
		if _, err := Parse(s); err == nil {
			t.Fatalf("expected error for %q", s)
		}
	}
}

func TestParseRejectsBadBase64(t *testing.T) {
	if _, err := Parse("sha512-!!!!"); err == nil {
		t.Fatal("expected base64 error")
	}
}

func mustB64(data, algo string) string {
	sum, err := digestOf([]byte(data), algo)
	if err != nil {
		panic(err)
	}
	return sum
}

func TestSHA256Hex(t *testing.T) {
	got := SHA256Hex([]byte("abc"))
	if got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("sha256 = %q", got)
	}
}
