package infrastructure

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestConcurrentExec_ValidationHelpers(t *testing.T) {
	t.Run("phát hiện thư mục tạm nilgate-sqk-* tồn dư và chuẩn hóa RunID/GeneratedAt cho so khớp byte-for-byte", func(t *testing.T) {
		tmp := t.TempDir()
		if err := os.Mkdir(filepath.Join(tmp, "nilgate-sqk-leaked"), 0o700); err != nil {
			t.Fatalf("tạo thư mục giả lập rác lỗi: %v", err)
		}
		if err := assertNoSquawkTempResidue(tmp); err == nil {
			t.Fatalf("phải phát hiện thư mục rác nilgate-sqk-leaked trong TMPDIR")
		}
		n1, err1 := normalizeEvidenceReportJSON([]byte(`{"runId":"r1","generatedAt":"2026-01-01T00:00:00Z","exitCode":0,"status":"PASS"}`))
		n2, err2 := normalizeEvidenceReportJSON([]byte(`{"runId":"r2","generatedAt":"2026-01-02T00:00:00Z","exitCode":0,"status":"PASS"}`))
		if err1 != nil || err2 != nil || !bytes.Equal(n1, n2) {
			t.Fatalf("chuẩn hóa JSON phải khớp 100%% byte-for-byte bất kể RunID/GeneratedAt: err1=%v err2=%v n1=%s n2=%s", err1, err2, n1, n2)
		}
		if _, err := normalizeEvidenceReportJSON([]byte(`{"exitCode":0}`)); err == nil {
			t.Fatalf("báo cáo thiếu runId/generatedAt phải báo lỗi")
		}
	})
}

func TestConcurrentExec_TenGoroutinesSharedSquawkCache(t *testing.T) {
	t.Run("Ca 1 (§4.2): 10 goroutine Runner.Run đồng thời dùng chung CacheDir dưới -race khớp 100% với bản đơn lẻ", func(t *testing.T) {
		cacheDir, binPath, shaBefore := locateAndCopySquawkToCache(t)
		req := RunRequest{
			CacheDir: cacheDir,
			Files: []SquawkInputFile{
				{RelPath: "drizzle/0001_lock.sql", SanitizedSQL: []byte("ALTER TABLE orders ADD CONSTRAINT fk_o_u FOREIGN KEY (user_id) REFERENCES users(id);\n")},
			},
		}
		baseRes, err := NewRunner().Run(context.Background(), req)
		if err != nil || baseRes.MissingBinary || baseRes.TimedOut {
			t.Fatalf("lượt đơn lẻ Runner.Run thất bại: res=%+v err=%v", baseRes, err)
		}

		const workers = 10
		startCh := make(chan struct{})
		results := make([]RunResult, workers)
		errs := make([]error, workers)
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-startCh
				results[idx], errs[idx] = NewRunner().Run(context.Background(), req)
			}(i)
		}
		close(startCh)
		wg.Wait()

		for i := range workers {
			if errs[i] != nil || results[i].MissingBinary || results[i].TimedOut || !bytes.Equal(results[i].RawJSON, baseRes.RawJSON) {
				t.Fatalf("goroutine #%d sai lệch hoặc lỗi: err=%v res=%+v", i, errs[i], results[i])
			}
		}
		if shaAfter := fileSHA256Hex(t, binPath); shaAfter != shaBefore {
			t.Fatalf("SHA-256 binary Squawk bị thay đổi sau chạy đồng thời")
		}
	})
}

func TestConcurrentExec_TenOSProcesses200Migrations(t *testing.T) {
	if testing.Short() {
		t.Skip("bỏ qua bài test 10 tiến trình OS trong chế độ -short")
	}
	t.Run("Ca 2 (§4.2): 10 tiến trình OS nilgate db check song song trên 10 worktree 200 migrations, p95 < 8s và 0 rác TMPDIR", func(t *testing.T) {
		const procs = 10
		cacheDir, binPath, shaBefore := locateAndCopySquawkToCache(t)
		nilgateBin := buildNilgateCLIForConcurrency(t)
		worktrees, wantExit := setup200MigrationsGitWorktrees(t, procs)
		isolatedTmp := t.TempDir()

		baseJSON := make([][]byte, procs)
		for i := range procs {
			code, norm, _, err := runNilgateSubprocess(nilgateBin, worktrees[i], cacheDir, isolatedTmp)
			if err != nil || code != wantExit[i] {
				t.Fatalf("lượt đơn lẻ worktree #%d thất bại: code=%d want=%d err=%v", i, code, wantExit[i], err)
			}
			baseJSON[i] = norm
		}

		startCh := make(chan struct{})
		codes := make([]int, procs)
		outputs := make([][]byte, procs)
		durs := make([]time.Duration, procs)
		errs := make([]error, procs)
		var wg sync.WaitGroup
		for i := range procs {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-startCh
				codes[idx], outputs[idx], durs[idx], errs[idx] = runNilgateSubprocess(nilgateBin, worktrees[idx], cacheDir, isolatedTmp)
			}(i)
		}
		close(startCh)
		wg.Wait()

		for i := range procs {
			if errs[i] != nil || codes[i] != wantExit[i] {
				t.Fatalf("tiến trình #%d sai mã thoát: code=%d want=%d err=%v", i, codes[i], wantExit[i], errs[i])
			}
			if !bytes.Equal(outputs[i], baseJSON[i]) {
				t.Fatalf("tiến trình #%d lệch byte-for-byte so với lượt đơn lẻ", i)
			}
		}
		med, p95, maxDur := computeP95Stats(durs)
		t.Logf("E2-S4-T5 10 tiến trình OS song song (200 migrations): median=%v p95=%v max=%v", med, p95, maxDur)
		if budget := concurrentP95Budget(); p95 >= budget {
			t.Fatalf("p95 vượt trần %v: median=%v p95=%v max=%v", budget, med, p95, maxDur)
		}
		if err := assertNoSquawkTempResidue(isolatedTmp); err != nil {
			t.Fatalf("phát hiện rác thư mục tạm sau 10 tiến trình: %v", err)
		}
		if shaAfter := fileSHA256Hex(t, binPath); shaAfter != shaBefore {
			t.Fatalf("SHA-256 binary Squawk trong bộ đệm dùng chung bị biến đổi")
		}
	})
}
