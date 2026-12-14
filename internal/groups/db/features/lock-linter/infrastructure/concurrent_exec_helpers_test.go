package infrastructure

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func locateAndCopySquawkToCache(t *testing.T) (cacheDir, binPath, shaHex string) {
	t.Helper()
	asset, ok := defaultPinnedSquawkAssets[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		t.Skip("nền tảng không nằm trong bảng ghim Squawk")
	}
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "..", ".."))
	if err != nil {
		t.Fatalf("lấy gốc repo lỗi: %v", err)
	}
	src := filepath.Join(repoRoot, filepath.FromSlash(DefaultSquawkCacheRelDir), asset.FileName)
	data, err := os.ReadFile(src)
	if err != nil {
		t.Skipf("chưa cài binary Squawk tại %s: %v", src, err)
	}
	cacheDir = t.TempDir()
	binPath = filepath.Join(cacheDir, asset.FileName)
	if err := os.WriteFile(binPath, data, 0o700); err != nil {
		t.Fatalf("sao chép binary Squawk lỗi: %v", err)
	}
	return cacheDir, binPath, fileSHA256Hex(t, binPath)
}

func fileSHA256Hex(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("mở %s lỗi: %v", path, err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatalf("băm %s lỗi: %v", path, err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func buildNilgateCLIForConcurrency(t *testing.T) string {
	t.Helper()
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "..", ".."))
	if err != nil {
		t.Fatalf("lấy gốc repo lỗi: %v", err)
	}
	binName := "nilgate"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", binPath, "./cmd/nilgate")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("biên dịch nilgate thất bại: %v\n%s", err, string(out))
	}
	return binPath
}

func setup200MigrationsGitWorktrees(t *testing.T, n int) ([]string, []int) {
	t.Helper()
	baseRepo := t.TempDir()
	runGitCmd(t, baseRepo, "init", "-q", "-b", "main")
	runGitCmd(t, baseRepo, "config", "user.email", "test@nilgate.local")
	runGitCmd(t, baseRepo, "config", "user.name", "Nilgate Test")
	writeTestRelFile(t, baseRepo, "nilgate.yaml", "version: \"0\"\ndefaultMode: blocking\n")

	baseTags := make([]string, 200)
	for i := range 200 {
		baseTags[i] = fmt.Sprintf("%04d_hist_%03d", i, i)
	}
	writeConcDrizzleSteps(t, baseRepo, baseTags, nil)
	runGitCmd(t, baseRepo, "add", ".")
	runGitCmd(t, baseRepo, "commit", "-q", "-m", "baseline 200 migrations")

	wtRoot := t.TempDir()
	worktrees := make([]string, n)
	wantExit := make([]int, n)
	for i := range n {
		wt := filepath.Join(wtRoot, fmt.Sprintf("pr-%d", i))
		runGitCmd(t, baseRepo, "worktree", "add", "-q", "-b", fmt.Sprintf("feat/pr-%d", i), wt, "main")
		tag := fmt.Sprintf("0200_pr_%d", i)
		overrides := map[string]string{}
		if i%2 == 0 {
			overrides[tag] = fmt.Sprintf("SET lock_timeout = '2s';\nCREATE TABLE IF NOT EXISTS pr_tbl_%d (id bigint PRIMARY KEY, code text NOT NULL);\n", i)
			writeTestRelFile(t, wt, fmt.Sprintf("drizzle/out-of-band/%s_idx.sql", tag),
				fmt.Sprintf("SET lock_timeout = '2s';\n--> statement-breakpoint\nCREATE INDEX CONCURRENTLY IF NOT EXISTS idx_pr_tbl_%d_code ON pr_tbl_%d (code);\n", i, i))
			wantExit[i] = 0
		} else {
			overrides[tag] = fmt.Sprintf("ALTER TABLE \"hist_000\" ADD CONSTRAINT \"fk_pr_%d\" FOREIGN KEY (\"id\") REFERENCES \"hist_001\"(\"id\");\n", i)
			wantExit[i] = 1
		}
		writeConcDrizzleSteps(t, wt, append(slices.Clone(baseTags), tag), overrides)
		runGitCmd(t, wt, "add", ".")
		runGitCmd(t, wt, "commit", "-q", "-m", fmt.Sprintf("pr %d", i))
		worktrees[i] = wt
	}
	return worktrees, wantExit
}

func writeConcDrizzleSteps(t *testing.T, repoDir string, tags []string, overrides map[string]string) {
	t.Helper()
	type jEntry struct {
		Idx         int    `json:"idx"`
		Version     string `json:"version"`
		When        int64  `json:"when"`
		Tag         string `json:"tag"`
		Breakpoints bool   `json:"breakpoints"`
	}
	entries := make([]jEntry, 0, len(tags))
	prevID := "00000000-0000-0000-0000-000000000000"
	for i, tag := range tags {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
		entries = append(entries, jEntry{Idx: i, Version: "7", When: int64(1700000000 + i), Tag: tag, Breakpoints: true})
		sqlBody := fmt.Sprintf("SET lock_timeout = '2s';\nCREATE TABLE IF NOT EXISTS \"hist_%03d\" (id bigint PRIMARY KEY);\n", i)
		if custom, ok := overrides[tag]; ok {
			sqlBody = custom
		}
		writeTestRelFile(t, repoDir, "drizzle/"+tag+".sql", sqlBody)
		snap := fmt.Sprintf(`{"id":%q,"prevId":%q,"version":"7","dialect":"postgresql"}`, id, prevID)
		writeTestRelFile(t, repoDir, fmt.Sprintf("drizzle/meta/%04d_snapshot.json", i), snap)
		prevID = id
	}
	journalRaw, _ := json.Marshal(map[string]any{"version": "7", "dialect": "postgresql", "entries": entries})
	writeTestRelFile(t, repoDir, "drizzle/meta/_journal.json", string(journalRaw))
}

func runNilgateSubprocess(binPath, workDir, cacheDir, tmpDir string) (int, []byte, time.Duration, error) {
	start := time.Now()
	cmd := exec.Command(binPath, "db", "check", "--policy-base", "main", "--base", "main", "--format", "json")
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(), "NILGATE_SUBTOOL_CACHE_DIR="+cacheDir, "TMPDIR="+tmpDir, "TMP="+tmpDir, "TEMP="+tmpDir)
	out, runErr := cmd.Output()
	dur := time.Since(start)
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return -1, nil, dur, runErr
		}
	}
	norm, err := normalizeEvidenceReportJSON(out)
	return exitCode, norm, dur, err
}

func normalizeEvidenceReportJSON(raw []byte) ([]byte, error) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("không thể giải mã JSON EvidenceReport: %w", err)
	}
	runID, _ := obj["runId"].(string)
	genAt, _ := obj["generatedAt"].(string)
	if strings.TrimSpace(runID) == "" || strings.TrimSpace(genAt) == "" {
		return nil, fmt.Errorf("EvidenceReport thiếu runId hoặc generatedAt")
	}
	delete(obj, "runId")
	delete(obj, "generatedAt")
	return json.Marshal(obj)
}

func assertNoSquawkTempResidue(tmpDir string) error {
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		return err
	}
	var leaked []string
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), "nilgate-sqk-") {
			leaked = append(leaked, ent.Name())
		}
	}
	if len(leaked) > 0 {
		return fmt.Errorf("còn %d thư mục tạm nilgate-sqk-* tồn dư: %v", len(leaked), leaked)
	}
	return nil
}

func concurrentP95Budget() time.Duration {
	if os.Getenv("CI") != "" && runtime.GOOS == "windows" {
		return 30 * time.Second
	}
	return 8 * time.Second
}

func computeP95Stats(samples []time.Duration) (median, p95, maxDur time.Duration) {
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	n := len(sorted)
	if n == 0 {
		return 0, 0, 0
	}
	median = (sorted[(n-1)/2] + sorted[n/2]) / 2
	p95Idx := min(max((95*n+99)/100-1, 0), n-1)
	return median, sorted[p95Idx], sorted[n-1]
}

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %s thất bại: %v\n%s", strings.Join(args, " "), err, string(out))
	}
}

func writeTestRelFile(t *testing.T, root, rel, content string) {
	t.Helper()
	abs := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
		t.Fatalf("mkdir %s lỗi: %v", rel, err)
	}
	if err := os.WriteFile(abs, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s lỗi: %v", rel, err)
	}
}
