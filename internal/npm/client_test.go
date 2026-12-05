// Author: Majid Mousavian Nezhadsadeghi
package npm_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"depguard/internal/npm"
	"depguard/internal/testutil"
)

func TestPackumentFetch(t *testing.T) {
	reg := testutil.NewRegistry(t)
	reg.SetPackument(testutil.Packument("demo", "1.0.0", reg.URL()+"/tarball/demo/1.0.0", "sha512-abc", nil))
	client := npm.NewClient(reg.URL(), 5*time.Second, false)
	pack, err := client.Packument(context.Background(), "demo")
	if err != nil {
		t.Fatalf("packument: %v", err)
	}
	if pack.Name != "demo" || pack.DistTags["latest"] != "1.0.0" {
		t.Fatalf("packument = %+v", pack)
	}
}

func TestScopedPackument(t *testing.T) {
	reg := testutil.NewRegistry(t)
	reg.SetPackument(testutil.Packument("@scope/demo", "1.0.0", reg.URL()+"/tarball/demo/1.0.0", "sha512-abc", nil))
	client := npm.NewClient(reg.URL(), 5*time.Second, false)
	if _, err := client.Packument(context.Background(), "@scope/demo"); err != nil {
		t.Fatalf("scoped packument: %v", err)
	}
}

func TestOfflineMakesNoRequests(t *testing.T) {
	reg := testutil.NewRegistry(t)
	reg.SetPackument(testutil.Packument("demo", "1.0.0", reg.URL()+"/tarball/demo/1.0.0", "sha512-abc", nil))
	client := npm.NewClient(reg.URL(), 5*time.Second, true)
	if _, err := client.Packument(context.Background(), "demo"); !errors.Is(err, npm.ErrOffline) {
		t.Fatalf("expected ErrOffline, got %v", err)
	}
	if _, err := client.Download(context.Background(), reg.URL()+"/tarball/demo/1.0.0", 1024); !errors.Is(err, npm.ErrOffline) {
		t.Fatalf("expected ErrOffline for download, got %v", err)
	}
	if got := reg.Requests(); got != 0 {
		t.Fatalf("offline client sent %d requests", got)
	}
}

func TestVersionNotFound(t *testing.T) {
	reg := testutil.NewRegistry(t)
	reg.SetPackument(testutil.Packument("demo", "1.0.0", reg.URL()+"/tarball/demo/1.0.0", "sha512-abc", nil))
	client := npm.NewClient(reg.URL(), 5*time.Second, false)
	if _, err := client.Version(context.Background(), "demo", "9.9.9"); !errors.Is(err, npm.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestAuthorizationNotLeakedToOtherHost(t *testing.T) {
	var authHeader atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader.Store(r.Header.Get("Authorization"))
		_, _ = w.Write([]byte("artifact"))
	}))
	defer other.Close()

	reg := testutil.NewRegistry(t)
	reg.SetPackument(testutil.Packument("demo", "1.0.0", other.URL+"/x.tgz", "sha512-abc", nil))
	client := npm.NewClient(reg.URL(), 5*time.Second, false)
	client.Token = "secret-token"
	if _, err := client.Download(context.Background(), other.URL+"/x.tgz", 1024); err != nil {
		t.Fatalf("download: %v", err)
	}
	if got, _ := authHeader.Load().(string); got != "" {
		t.Fatalf("authorization header leaked to a foreign host: %q", got)
	}
}
