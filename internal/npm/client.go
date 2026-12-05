// Author: Majid Mousavian Nezhadsadeghi

// registry.go implements the registry client used by the npm adapter.
//
// All requests go directly to the configured registry. There is no telemetry
// and no intermediate service. When the client is offline it refuses to build
// or send any request at all.
package npm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrOffline is returned when a network operation is attempted offline.
var ErrOffline = errors.New("registry access disabled: offline mode")

// ErrNotFound is returned for 404 responses.
var ErrNotFound = errors.New("package not found in registry")

// MaxMetadataBytes bounds a registry metadata document.
const MaxMetadataBytes = 32 << 20

// Dist describes where a version artifact lives and how it can be verified.
type Dist struct {
	Tarball   string `json:"tarball"`
	Integrity string `json:"integrity"`
	Shasum    string `json:"shasum"`
}

// Maintainer is a registry maintainer record.
type Maintainer struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Username string `json:"username"`
}

// VersionMetadata is one version entry of a registry packument.
type VersionMetadata struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Dist                 Dist              `json:"dist"`
	Scripts              map[string]string `json:"scripts"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	Maintainers          []Maintainer      `json:"maintainers"`
	Repository           json.RawMessage   `json:"repository"`
	License              json.RawMessage   `json:"license"`
	Engines              json.RawMessage   `json:"engines"`
	Deprecated           string            `json:"deprecated"`
	HasInstallScript     bool              `json:"hasInstallScript"`
}

// Packument is the full document served for a package name.
type Packument struct {
	Name        string                     `json:"name"`
	Description string                     `json:"description"`
	DistTags    map[string]string          `json:"dist-tags"`
	Versions    map[string]VersionMetadata `json:"versions"`
	Time        map[string]string          `json:"time"`
	Maintainers []Maintainer               `json:"maintainers"`
	Repository  json.RawMessage            `json:"repository"`
	Keywords    []string                   `json:"keywords"`
	License     json.RawMessage            `json:"license"`
}

// Client performs registry requests.
type Client struct {
	BaseURL   string
	Token     string
	UserAgent string
	HTTP      *http.Client
	Offline   bool
}

// NewClient builds a client for the given registry.
func NewClient(baseURL string, timeout time.Duration, offline bool) *Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &Client{
		BaseURL:   strings.TrimRight(baseURL, "/"),
		UserAgent: "depguard/1.0.0",
		HTTP:      &http.Client{Timeout: timeout},
		Offline:   offline,
	}
}

// PackumentURL returns the URL used for a package document.
func (c *Client) PackumentURL(name string) string {
	return c.BaseURL + "/" + url.PathEscape(name)
}

// Packument fetches the package document.
func (c *Client) Packument(ctx context.Context, name string) (*Packument, error) {
	var p Packument
	if err := c.do(ctx, url.PathEscape(name), &p); err != nil {
		return nil, err
	}
	if p.Name != "" && p.Name != name {
		return nil, fmt.Errorf("registry returned package %q for %q", p.Name, name)
	}
	return &p, nil
}

// Version fetches metadata for one version.
func (c *Client) Version(ctx context.Context, name, version string) (*VersionMetadata, error) {
	var v VersionMetadata
	if err := c.do(ctx, url.PathEscape(name)+"/"+url.PathEscape(version), &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func (c *Client) do(ctx context.Context, path string, out any) error {
	if c.Offline {
		return ErrOffline
	}
	if c.HTTP == nil {
		return errors.New("registry client has no HTTP transport")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/"+path, nil)
	if err != nil {
		return fmt.Errorf("build registry request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		// Transport errors may contain URLs; keep them but never include headers.
		return fmt.Errorf("registry request failed: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
	}()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusUnauthorized, http.StatusForbidden:
		return errors.New("registry rejected the request (authentication required)")
	default:
		return fmt.Errorf("registry returned HTTP %d", resp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, MaxMetadataBytes))
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("decode registry response: %w", err)
	}
	return nil
}

// Download fetches an artifact. Authorization is only attached when the
// artifact host matches the registry host, so a token is never sent to a CDN.
func (c *Client) Download(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	if c.Offline {
		return nil, ErrOffline
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid artifact URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("unsupported artifact URL scheme %q", parsed.Scheme)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", c.UserAgent)
	if base, err := url.Parse(c.BaseURL); err == nil && c.Token != "" && sameHost(base, parsed) {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download artifact: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("artifact download returned HTTP %d", resp.StatusCode)
	}
	if maxBytes <= 0 {
		maxBytes = 256 << 20
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read artifact: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("artifact exceeds the size limit")
	}
	return data, nil
}

func sameHost(a, b *url.URL) bool {
	return strings.EqualFold(a.Host, b.Host)
}

// RepositoryURL renders the repository field of a version.
func (v *VersionMetadata) RepositoryURL() string {
	return rawField(v.Repository, "url")
}

// LicenseString renders the license field of a version.
func (v *VersionMetadata) LicenseString() string {
	return rawField(v.License, "type")
}

func rawField(raw json.RawMessage, field string) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var obj map[string]string
	if err := json.Unmarshal(raw, &obj); err == nil {
		return obj[field]
	}
	return ""
}
