// Author: Majid Mousavian Nezhadsadeghi

// Package integrity parses and verifies Subresource Integrity style hashes and
// provides the local digest helpers used by the cache.
//
// A matching hash proves that an artifact is the one the registry described.
// It does not prove that the artifact is safe.
package integrity

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Hash is one parsed integrity entry.
type Hash struct {
	Algo   string
	Digest string
}

// Errors surfaced by verification.
var (
	ErrNoIntegrity  = errors.New("no integrity value provided")
	ErrNoMatch      = errors.New("integrity hash does not match artifact")
	ErrWeakHashOnly = errors.New("only a weak hash algorithm was provided")
)

// Parse splits an integrity string such as "sha512-... sha1-...".
func Parse(s string) ([]Hash, error) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return nil, ErrNoIntegrity
	}
	out := make([]Hash, 0, len(fields))
	for _, f := range fields {
		idx := strings.IndexByte(f, '-')
		if idx <= 0 || idx == len(f)-1 {
			return nil, fmt.Errorf("malformed integrity entry %q", f)
		}
		algo := strings.ToLower(f[:idx])
		switch algo {
		case "sha512", "sha384", "sha256", "sha1":
		default:
			return nil, fmt.Errorf("unsupported integrity algorithm %q", algo)
		}
		digest := f[idx+1:]
		if _, err := base64.StdEncoding.DecodeString(digest); err != nil {
			return nil, fmt.Errorf("integrity digest for %s is not valid base64: %w", algo, err)
		}
		out = append(out, Hash{Algo: algo, Digest: digest})
	}
	return out, nil
}

// Verify checks data against every supplied hash and returns the algorithm that
// matched. Empty integrity strings are rejected because an unverified artifact
// must never be treated as verified.
func Verify(data []byte, integrity string) (string, error) {
	hashes, err := Parse(integrity)
	if err != nil {
		return "", err
	}
	for _, h := range hashes {
		sum, err := digestOf(data, h.Algo)
		if err != nil {
			return "", err
		}
		if subtleEqual(sum, h.Digest) {
			return h.Algo, nil
		}
	}
	return "", ErrNoMatch
}

func digestOf(data []byte, algo string) (string, error) {
	switch algo {
	case "sha512":
		sum := sha512.Sum512(data)
		return base64.StdEncoding.EncodeToString(sum[:]), nil
	case "sha384":
		sum := sha512.Sum384(data)
		return base64.StdEncoding.EncodeToString(sum[:]), nil
	case "sha256":
		sum := sha256.Sum256(data)
		return base64.StdEncoding.EncodeToString(sum[:]), nil
	case "sha1":
		sum := sha1.Sum(data)
		return base64.StdEncoding.EncodeToString(sum[:]), nil
	default:
		return "", fmt.Errorf("unsupported algorithm %q", algo)
	}
}

func subtleEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// SHA512B64 returns the npm style sha512 integrity value.
func SHA512B64(data []byte) string {
	sum := sha512.Sum512(data)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

// SHA256Hex returns a hex encoded sha256 digest, used for release checksums.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
