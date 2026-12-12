package main

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBootstrapSquawkParentSymlinkTraversalBlocked(t *testing.T) {
	t.Run("từ chối symlink ở thư mục cha nhiều cấp và không tạo thư mục con xuyên symlink", func(t *testing.T) {
		root := t.TempDir()
		realOutside := filepath.Join(t.TempDir(), "real_outside")
		if err := os.MkdirAll(realOutside, 0o750); err != nil {
			t.Fatalf("tạo thư mục ngoài: %v", err)
		}
		symRoot := filepath.Join(root, "sym_root")
		if err := os.Symlink(realOutside, symRoot); err != nil {
			t.Fatalf("tạo symlink cha: %v", err)
		}

		nestedCache := filepath.Join(symRoot, "sub", "v2.75.0")
		_, code, err := bootstrapSquawk(context.Background(), bootstrapOptions{
			CacheDir: nestedCache,
			Platform: "darwin/arm64",
			BaseURL:  "https://github.com/sbdchd/squawk/releases/download/v2.75.0",
			Assets:   pinnedSquawkAssets,
		})
		if code != 2 || err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("phải từ chối đường dẫn đi qua symlink cha: code=%d err=%v", code, err)
		}
		if _, statErr := os.Lstat(filepath.Join(realOutside, "sub")); !os.IsNotExist(statErr) {
			t.Fatalf("không được phép tạo thư mục con xuyên qua symlink cha vào %s", realOutside)
		}
	})
}

func TestValidateRedirectBlocksDowngradeAndSSRF(t *testing.T) {
	mustReq := func(raw string) *http.Request {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse url %s: %v", raw, err)
		}
		return &http.Request{URL: u}
	}

	t.Run("chặn chuyển hướng hạ cấp giao thức và SSRF từ https sang loopback/link-local/private", func(t *testing.T) {
		origin := mustReq("https://github.com/sbdchd/squawk/releases/download/v2.75.0/squawk-darwin-arm64")
		blocked := []string{
			"http://127.0.0.1:8080/evil",
			"https://127.0.0.1/evil",
			"https://localhost/evil",
			"https://[::1]/evil",
			"https://169.254.169.254/latest/meta-data/",
			"https://10.0.0.5/internal",
			"http://release-assets.githubusercontent.com/downgrade",
		}
		for _, target := range blocked {
			if err := validateRedirect(mustReq(target), []*http.Request{origin}); err == nil {
				t.Fatalf("phải chặn chuyển hướng nguy hiểm sang %s", target)
			}
		}
		if err := validateRedirect(mustReq("https://release-assets.githubusercontent.com/asset"), []*http.Request{origin}); err != nil {
			t.Fatalf("chuyển hướng https hợp lệ bị từ chối: %v", err)
		}
		loopOrigin := mustReq("http://127.0.0.1:9999/start")
		if err := validateRedirect(mustReq("http://127.0.0.1:9999/next"), []*http.Request{loopOrigin}); err != nil {
			t.Fatalf("chuyển hướng loopback thử nghiệm hợp lệ bị từ chối: %v", err)
		}
	})
}
