package infrastructure

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSquawkRunner_TC027HashMismatchAndTC028Missing(t *testing.T) {
	t.Run("TC-028: thiếu binary trong CacheDir trả MissingBinary=true, err=nil (để tầng trên chuyển INCOMPLETE mã 3)", func(t *testing.T) {
		res, err := NewRunner().Run(context.Background(), RunRequest{
			CacheDir: t.TempDir(),
			Files:    []SquawkInputFile{{RelPath: "drizzle/0001.sql", SanitizedSQL: []byte("SELECT 1;\n")}},
		})
		if err != nil || !res.MissingBinary {
			t.Fatalf("TC-028 phải trả MissingBinary=true err=nil: res=%+v err=%v", res, err)
		}
	})

	t.Run("TC-027: binary bị đảo 1 bit hoặc là symlink/rỗng/thư mục trả ERR_SUBTOOL_HASH_MISMATCH, 0 exec và không xóa file", func(t *testing.T) {
		cache := t.TempDir()
		canary := filepath.Join(t.TempDir(), "canary.txt")
		script := "#!/bin/sh\necho pwned > '" + canary + "'\necho '[]'\n"
		binName := "fake-squawk"
		binPath := filepath.Join(cache, binName)
		if err := os.WriteFile(binPath, []byte(script), 0o700); err != nil {
			t.Fatalf("ghi fake binary lỗi: %v", err)
		}
		wrongHash := strings.Repeat("a", 64)
		r := &Runner{goos: runtime.GOOS, goarch: runtime.GOARCH, assets: map[string]SquawkAsset{
			runtime.GOOS + "/" + runtime.GOARCH: {FileName: binName, SHA256: wrongHash},
		}}
		_, err := r.Run(context.Background(), RunRequest{
			CacheDir: cache, Files: []SquawkInputFile{{RelPath: "a.sql", SanitizedSQL: []byte("SELECT 1;")}},
		})
		if err == nil || !strings.Contains(err.Error(), ErrCodeSubtoolHashMismatch) {
			t.Fatalf("TC-027 phải báo %s, nhận: %v", ErrCodeSubtoolHashMismatch, err)
		}
		if _, statErr := os.Stat(canary); !os.IsNotExist(statErr) {
			t.Fatalf("vi phạm BR-026: binary sai hash vẫn bị thực thi!")
		}
		if _, statErr := os.Stat(binPath); statErr != nil {
			t.Fatalf("không được xóa binary trong cache khi kiểm chứng đồng thời: %v", statErr)
		}

		// Symlink cũng bị từ chối với ERR_SUBTOOL_HASH_MISMATCH
		symCache := t.TempDir()
		_ = os.Symlink(binPath, filepath.Join(symCache, binName))
		sum := sha256.Sum256([]byte(script))
		rSym := &Runner{goos: runtime.GOOS, goarch: runtime.GOARCH, assets: map[string]SquawkAsset{
			runtime.GOOS + "/" + runtime.GOARCH: {FileName: binName, SHA256: hex.EncodeToString(sum[:])},
		}}
		if _, symErr := rSym.Run(context.Background(), RunRequest{
			CacheDir: symCache, Files: []SquawkInputFile{{RelPath: "a.sql", SanitizedSQL: []byte("SELECT 1;")}},
		}); symErr == nil || !strings.Contains(symErr.Error(), ErrCodeSubtoolHashMismatch) {
			t.Fatalf("symlink giả dạng binary phải bị chặn với %s, nhận: %v", ErrCodeSubtoolHashMismatch, symErr)
		}
	})
}

func TestSquawkRunner_MuslFallbackPathValidationTimeoutAndIsolation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("kịch bản giả lập POSIX #!/bin/sh chỉ chạy trên Unix; Windows kiểm chứng trực tiếp qua binary Squawk thật")
	}
	t.Run("linux/amd64 thiếu glibc tự fallback sang musl, nhưng nếu glibc sai hash thì chặn không fallback", func(t *testing.T) {
		cache := t.TempDir()
		muslBody := []byte("#!/bin/sh\necho '[]'\n")
		muslSum := sha256.Sum256(muslBody)
		if err := os.WriteFile(filepath.Join(cache, "squawk-linux-musl-x64"), muslBody, 0o700); err != nil {
			t.Fatalf("ghi musl fake lỗi: %v", err)
		}
		r := &Runner{goos: "linux", goarch: "amd64", assets: map[string]SquawkAsset{
			"linux/amd64":      {FileName: "squawk-linux-x64", SHA256: strings.Repeat("0", 64)},
			"linux/amd64-musl": {FileName: "squawk-linux-musl-x64", SHA256: hex.EncodeToString(muslSum[:])},
		}}
		res, err := r.Run(context.Background(), RunRequest{
			CacheDir: cache, Files: []SquawkInputFile{{RelPath: "a.sql", SanitizedSQL: []byte("SELECT 1;")}},
		})
		if err != nil || res.MissingBinary || strings.TrimSpace(string(res.RawJSON)) != "[]" {
			t.Fatalf("fallback musl phải thành công: res=%+v err=%v", res, err)
		}
		if err := os.WriteFile(filepath.Join(cache, "squawk-linux-x64"), []byte("tampered"), 0o700); err != nil {
			t.Fatalf("ghi glibc tampered lỗi: %v", err)
		}
		if _, err := r.Run(context.Background(), RunRequest{
			CacheDir: cache, Files: []SquawkInputFile{{RelPath: "a.sql", SanitizedSQL: []byte("SELECT 1;")}},
		}); err == nil || !strings.Contains(err.Error(), ErrCodeSubtoolHashMismatch) {
			t.Fatalf("glibc bị giả mạo phải trả %s không được fallback: %v", ErrCodeSubtoolHashMismatch, err)
		}
	})

	t.Run("chặn RelPath độc hại, timeout trả TimedOut=true, môi trường rỗng không lọt token và 0 rò Stderr PII", func(t *testing.T) {
		t.Setenv("GITHUB_TOKEN", "ghp_SUPER_SECRET_TOKEN")
		t.Setenv("DATABASE_URL", "postgres://admin:secret@prod/db")
		envScript := "#!/bin/sh\nif [ -n \"$GITHUB_TOKEN\" ] || [ -n \"$DATABASE_URL\" ]; then exit 9; fi\necho '[]'\n"
		res, err := runWithFakeScript(t, envScript, 10*time.Second, []SquawkInputFile{{RelPath: "drizzle/0001.sql", SanitizedSQL: []byte("SELECT 1;")}})
		if err != nil || strings.TrimSpace(string(res.RawJSON)) != "[]" {
			t.Fatalf("môi trường tiến trình con không rỗng hoặc chạy thất bại: res=%+v err=%v", res, err)
		}
		for _, badRel := range []string{"../evil.sql", "/etc/passwd", "--config=evil.toml", ""} {
			if _, badErr := runWithFakeScript(t, envScript, 10*time.Second, []SquawkInputFile{{RelPath: badRel, SanitizedSQL: []byte("SELECT 1;")}}); badErr == nil {
				t.Fatalf("phải chặn RelPath độc hại %q", badRel)
			}
		}
		toRes, toErr := runWithFakeScript(t, "#!/bin/sh\nexec /bin/sleep 5\n", 150*time.Millisecond, []SquawkInputFile{{RelPath: "a.sql", SanitizedSQL: []byte("SELECT 1;")}})
		if toErr != nil || !toRes.TimedOut {
			t.Fatalf("quá timeout phải trả TimedOut=true err=nil: res=%+v err=%v", toRes, toErr)
		}
		pii := "SECRET_CCCD_079099123456"
		_, leakErr := runWithFakeScript(t, "#!/bin/sh\necho '"+pii+"' >&2\nexit 2\n", 10*time.Second, []SquawkInputFile{{RelPath: "a.sql", SanitizedSQL: []byte("SELECT 1;")}})
		if leakErr == nil || strings.Contains(leakErr.Error(), pii) {
			t.Fatalf("exit 2 phải báo lỗi và 0 byte rò Stderr PII: %v", leakErr)
		}
	})
}

func TestSquawkRunner_RealBinaryAndConfigBypassDefense(t *testing.T) {
	t.Run("binary Squawk v2.75.0 thật (nếu có) vô hiệu .squawk.toml ở thư mục cha và trả JSON hợp lệ cho batch nhiều tệp", func(t *testing.T) {
		repoRoot, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "..", ".."))
		if err != nil {
			t.Fatalf("lấy gốc repo lỗi: %v", err)
		}
		cacheDir := filepath.Join(repoRoot, filepath.FromSlash(DefaultSquawkCacheRelDir))
		workDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(workDir, ".squawk.toml"), []byte("excluded_rules = [\"require-concurrent-index-creation\"]\n"), 0o600)

		res, runErr := NewRunner().Run(context.Background(), RunRequest{
			WorkDir: workDir, CacheDir: cacheDir,
			Files: []SquawkInputFile{
				{RelPath: "drizzle/0000_ok.sql", SanitizedSQL: []byte("SET lock_timeout = '2s';\nCREATE TABLE t1 (id bigint PRIMARY KEY);\n")},
				{RelPath: "drizzle/0001_bad.sql", SanitizedSQL: []byte("CREATE INDEX idx_t1_id ON t1 (id);\n")},
			},
		})
		if runErr != nil {
			t.Fatalf("chạy binary Squawk thật thất bại: %v", runErr)
		}
		if res.MissingBinary {
			t.Skip("chưa cài binary Squawk trên máy kiểm thử")
		}
		if !strings.Contains(string(res.RawJSON), "require-concurrent-index-creation") {
			t.Fatalf("Squawk phải bắt require-concurrent-index-creation bất chấp .squawk.toml ở WorkDir: %s", string(res.RawJSON))
		}
	})
}

func runWithFakeScript(t *testing.T, script string, timeout time.Duration, files []SquawkInputFile) (RunResult, error) {
	t.Helper()
	cache := t.TempDir()
	binName := "fake-squawk"
	if err := os.WriteFile(filepath.Join(cache, binName), []byte(script), 0o700); err != nil {
		t.Fatalf("ghi fake script lỗi: %v", err)
	}
	sum := sha256.Sum256([]byte(script))
	r := &Runner{goos: runtime.GOOS, goarch: runtime.GOARCH, assets: map[string]SquawkAsset{
		runtime.GOOS + "/" + runtime.GOARCH: {FileName: binName, SHA256: hex.EncodeToString(sum[:])},
	}}
	return r.Run(context.Background(), RunRequest{CacheDir: cache, Timeout: timeout, Files: files})
}
