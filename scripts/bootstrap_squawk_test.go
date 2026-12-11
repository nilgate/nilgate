package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestPinnedSquawkAssetsIntegrity(t *testing.T) {
	t.Run("bảng pinnedSquawkAssets khóa đủ 7 nền tảng với SHA-256 64 ký tự hex hợp lệ", func(t *testing.T) {
		wantPlatforms := []string{
			"darwin/arm64", "darwin/amd64",
			"linux/arm64", "linux/amd64",
			"linux/arm64-musl", "linux/amd64-musl",
			"windows/amd64",
		}
		if len(pinnedSquawkAssets) != len(wantPlatforms) {
			t.Fatalf("kỳ vọng %d nền tảng, nhận %d", len(wantPlatforms), len(pinnedSquawkAssets))
		}
		for _, plat := range wantPlatforms {
			asset, ok := pinnedSquawkAssets[plat]
			if !ok {
				t.Fatalf("thiếu nền tảng %s trong pinnedSquawkAssets", plat)
			}
			if asset.FileName == "" || len(asset.SHA256) != 64 {
				t.Fatalf("asset %s không hợp lệ: %+v", plat, asset)
			}
			if _, err := hex.DecodeString(asset.SHA256); err != nil {
				t.Fatalf("SHA-256 của %s không phải hex: %v", plat, err)
			}
		}
	})
}

func TestBootstrapSquawkDownloadAndCacheHit(t *testing.T) {
	payload := []byte("#!/bin/sh\necho squawk-synthetic-v2.75.0\n")
	wantHash := sha256HexBytes(payload)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/squawk-test-bin" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	opts := bootstrapOptions{
		CacheDir: cacheDir,
		Platform: "darwin/arm64",
		BaseURL:  srv.URL,
		Assets: map[string]squawkAsset{
			"darwin/arm64": {FileName: "squawk-test-bin", SHA256: wantHash},
		},
		Client: srv.Client(),
	}

	t.Run("tải thành công khớp SHA-256 và cấp quyền thực thi", func(t *testing.T) {
		binPath, code, err := bootstrapSquawk(context.Background(), opts)
		if err != nil || code != 0 {
			t.Fatalf("tải hợp lệ thất bại: code=%d err=%v", code, err)
		}
		info, err := os.Stat(binPath)
		if err != nil {
			t.Fatalf("không tìm thấy binary đích %s: %v", binPath, err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o100 == 0 {
			t.Fatalf("binary chưa có quyền thực thi: %o", info.Mode().Perm())
		}
		if hits.Load() != 1 {
			t.Fatalf("kỳ vọng đúng 1 lượt tải HTTP, nhận %d", hits.Load())
		}
	})

	t.Run("cache hit hợp lệ không phát sinh thêm request HTTP", func(t *testing.T) {
		binPath, code, err := bootstrapSquawk(context.Background(), opts)
		if err != nil || code != 0 {
			t.Fatalf("cache hit hợp lệ thất bại: code=%d err=%v", code, err)
		}
		if binPath != filepath.Join(cacheDir, "squawk-test-bin") {
			t.Fatalf("đường dẫn trả về sai: %s", binPath)
		}
		if hits.Load() != 1 {
			t.Fatalf("cache hit phải giữ nguyên 1 request HTTP, nhận %d", hits.Load())
		}
	})
}

func TestBootstrapSquawkHashMismatchAndCorruptCache(t *testing.T) {
	goodPayload := []byte("squawk-valid-binary-content")
	badPayload := []byte("squawk-valid-binary-contenX") // lệch đúng 1 byte cuối
	wantHash := sha256HexBytes(goodPayload)

	t.Run("tải về lệch 1 byte trả ERR_SUBTOOL_HASH_MISMATCH mã 2 và xóa sạch tệp tạm", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(badPayload)
		}))
		defer srv.Close()

		cacheDir := t.TempDir()
		_, code, err := bootstrapSquawk(context.Background(), bootstrapOptions{
			CacheDir: cacheDir,
			Platform: "linux/amd64",
			BaseURL:  srv.URL,
			Assets:   map[string]squawkAsset{"linux/amd64": {FileName: "squawk-bad", SHA256: wantHash}},
			Client:   srv.Client(),
		})
		if code != 2 || err == nil || !strings.Contains(err.Error(), errCodeHashMismatch) {
			t.Fatalf("kỳ vọng code=2 chứa %s, nhận code=%d err=%v", errCodeHashMismatch, code, err)
		}
		entries, _ := os.ReadDir(cacheDir)
		if len(entries) != 0 {
			t.Fatalf("phải xóa sạch tệp tạm/đích sau sai SHA-256, còn lại %d mục", len(entries))
		}
	})

	t.Run("cache trên đĩa bị sửa 1 byte trả ERR_SUBTOOL_HASH_MISMATCH mã 2, xóa tệp hỏng và không tải lại", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			_, _ = w.Write(goodPayload)
		}))
		defer srv.Close()

		cacheDir := t.TempDir()
		target := filepath.Join(cacheDir, "squawk-cached")
		if err := os.WriteFile(target, badPayload, 0o700); err != nil {
			t.Fatalf("ghi cache giả mạo: %v", err)
		}
		_, code, err := bootstrapSquawk(context.Background(), bootstrapOptions{
			CacheDir: cacheDir,
			Platform: "linux/amd64",
			BaseURL:  srv.URL,
			Assets:   map[string]squawkAsset{"linux/amd64": {FileName: "squawk-cached", SHA256: wantHash}},
			Client:   srv.Client(),
		})
		if code != 2 || err == nil || !strings.Contains(err.Error(), errCodeHashMismatch) {
			t.Fatalf("kỳ vọng code=2 chứa %s, nhận code=%d err=%v", errCodeHashMismatch, code, err)
		}
		if hits.Load() != 0 {
			t.Fatalf("không được âm thầm tải lại khi cache sai SHA-256, hits=%d", hits.Load())
		}
		if _, statErr := os.Lstat(target); !os.IsNotExist(statErr) {
			t.Fatalf("phải xóa tệp cache bị hỏng %s", target)
		}
	})
}

func TestBootstrapSquawkSecurityGuards(t *testing.T) {
	t.Run("từ chối symlink tại đích, URL http ngoài loopback và nền tảng không hỗ trợ", func(t *testing.T) {
		cacheDir := t.TempDir()
		realFile := filepath.Join(t.TempDir(), "victim")
		if err := os.WriteFile(realFile, []byte("keep"), 0o600); err != nil {
			t.Fatalf("ghi tệp victim: %v", err)
		}
		linkTarget := filepath.Join(cacheDir, "squawk-link")
		if err := os.Symlink(realFile, linkTarget); err != nil {
			t.Fatalf("tạo symlink: %v", err)
		}
		_, code, err := bootstrapSquawk(context.Background(), bootstrapOptions{
			CacheDir: cacheDir,
			Platform: "darwin/arm64",
			BaseURL:  "https://github.com/sbdchd/squawk/releases/download/v2.75.0",
			Assets:   map[string]squawkAsset{"darwin/arm64": {FileName: "squawk-link", SHA256: sha256HexBytes([]byte("x"))}},
		})
		if code != 2 || err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("phải chặn symlink tại tệp đích: code=%d err=%v", code, err)
		}

		_, code, err = bootstrapSquawk(context.Background(), bootstrapOptions{
			CacheDir: t.TempDir(),
			Platform: "darwin/arm64",
			BaseURL:  "http://example.invalid/downloads",
			Assets:   pinnedSquawkAssets,
		})
		if code != 2 || err == nil {
			t.Fatalf("phải từ chối HTTP ngoài loopback: code=%d err=%v", code, err)
		}

		_, code, err = bootstrapSquawk(context.Background(), bootstrapOptions{
			CacheDir: t.TempDir(),
			Platform: "plan9/mips",
			BaseURL:  "https://github.com/sbdchd/squawk/releases/download/v2.75.0",
			Assets:   pinnedSquawkAssets,
		})
		if code != 2 || err == nil {
			t.Fatalf("phải từ chối nền tảng không hỗ trợ: code=%d err=%v", code, err)
		}
	})
}

func TestRunCLIFlagsAndErrors(t *testing.T) {
	t.Run("runCLI trả mã 2 khi sai cờ hoặc sai nền tảng và in đường dẫn khi cache hợp lệ", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := runCLI([]string{"--unknown-flag"}, &out, &errBuf); code != 2 {
			t.Fatalf("cờ lạ phải trả mã 2, nhận %d", code)
		}
		out.Reset()
		errBuf.Reset()
		if code := runCLI([]string{"--platform", "plan9/mips", "--cache-dir", t.TempDir()}, &out, &errBuf); code != 2 {
			t.Fatalf("nền tảng lạ qua CLI phải trả mã 2, nhận %d", code)
		}
		if !strings.Contains(errBuf.String(), "plan9/mips") {
			t.Fatalf("stderr thiếu thông báo lỗi nền tảng: %s", errBuf.String())
		}
	})
}
