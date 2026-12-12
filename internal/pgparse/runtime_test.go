package pgparse

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"

	pg_query "github.com/pganalyze/pg_query_go/v6"

	"github.com/nilgate/nilgate/internal/pgparse/wasm"
	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

const (
	lazyHelperEnvKey    = "NILGATE_PGPARSE_LAZY_HELPER"
	expectedPGVersion   = int32(170007)
	maxIdleHeapBytes    = uint64(64 << 20)
	concurrentWorkers   = 16
	iterationsPerWorker = 6
)

func TestEmbeddedWASMIntegrity(t *testing.T) {
	t.Run("mã băm SHA-256 của bytecode WASM nhúng khớp 100% bản gốc wasilibs/go-pgquery", func(t *testing.T) {
		assertBytesSHA256(t, "libpg_query.so", wasm.LibPGQuery, wasm.LibPGQuerySHA256)
		assertBytesSHA256(t, "memory.wasm", wasm.Memory, wasm.MemorySHA256)
	})
}

func assertBytesSHA256(t *testing.T, name string, data []byte, expectedHex string) {
	t.Helper()
	if len(data) == 0 {
		t.Fatalf("tệp WASM nhúng %s đang rỗng", name)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != expectedHex {
		t.Fatalf("SHA-256 %s không khớp: nhận %s, kỳ vọng %s", name, got, expectedHex)
	}
}

func TestLazyRuntimeInit(t *testing.T) {
	t.Run("tiến trình không gọi ParseProto/ScanProto tốn 0 MB WASM và tiến trình chính chỉ nạp ở lần gọi đầu", func(t *testing.T) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestLazyRuntimeInitHelper$", "-test.v")
		cmd.Env = append(os.Environ(), lazyHelperEnvKey+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("tiến trình con kiểm tra lệnh không parse SQL thất bại: %v\n%s", err, string(out))
		}
		res, err := ParseProto("SELECT 1;")
		if err != nil || res.GetVersion() != expectedPGVersion {
			t.Fatalf("ParseProto lần đầu thất bại: res=%v, err=%v", res, err)
		}
		if !IsRuntimeInitialized() {
			t.Fatal("IsRuntimeInitialized phải bằng true sau khi ParseProto thành công")
		}
	})
}

func TestLazyRuntimeInitHelper(t *testing.T) {
	if os.Getenv(lazyHelperEnvKey) != "1" {
		return
	}
	if IsRuntimeInitialized() {
		t.Fatal("runtime wazero không được phép khởi tạo khi lệnh không gọi ParseProto/ScanProto")
	}
	var idleMem runtime.MemStats
	runtime.ReadMemStats(&idleMem)
	if idleMem.HeapAlloc > maxIdleHeapBytes {
		t.Fatalf("bộ nhớ HeapAlloc khi chưa nạp WASM quá cao: %d bytes (> %d)", idleMem.HeapAlloc, maxIdleHeapBytes)
	}
}

func TestPG17_7ParserAndScanner(t *testing.T) {
	t.Run("ParseProto trả đúng AST PostgreSQL 17.7 (170007) và ScanProto tách đúng SQL_COMMENT", func(t *testing.T) {
		ddl := "CREATE TABLE accounts (id int4 PRIMARY KEY, email text NOT NULL);"
		tree, err := ParseProto(ddl)
		if err != nil {
			t.Fatalf("ParseProto DDL hợp lệ thất bại: %v", err)
		}
		if !IsRuntimeInitialized() {
			t.Fatal("IsRuntimeInitialized phải bằng true sau ParseProto")
		}
		if tree.GetVersion() != expectedPGVersion || len(tree.GetStmts()) != 1 {
			t.Fatalf("kết quả AST bất thường: version=%d, stmts=%d", tree.GetVersion(), len(tree.GetStmts()))
		}
		scanRes, err := ScanProto("SELECT 1; -- nilgate-ignore: NG-DB-001\n")
		if err != nil {
			t.Fatalf("ScanProto thất bại: %v", err)
		}
		if !hasTokenKind(scanRes, pg_query.Token_SQL_COMMENT) {
			t.Fatal("ScanProto không nhận diện được token SQL_COMMENT")
		}
	})
}

func hasTokenKind(scanRes *pg_query.ScanResult, kind pg_query.Token) bool {
	for _, tok := range scanRes.GetTokens() {
		if tok.GetToken() == kind {
			return true
		}
	}
	return false
}

func TestStdoutStderrIsolationAndErrorSafety(t *testing.T) {
	t.Run("wazero gắn io.Discard, 0 byte rò ra os.Stdout/os.Stderr và err.Error() không rò bẫy PII", func(t *testing.T) {
		if wasmStdoutSink != io.Discard || wasmStderrSink != io.Discard {
			t.Fatalf("luồng WASM phải là io.Discard (stdout=%T, stderr=%T)", wasmStdoutSink, wasmStderrSink)
		}
		bundle := synthetic.NewGenerator(42).BuildTrapBundle()
		piiTokens := []string{
			bundle.CCCD, bundle.PhonePlain, bundle.Email,
			bundle.DSN, bundle.JWT, bundle.APIKey, bundle.PEMKey,
		}
		brokenTrapSQL := fmt.Sprintf(
			"CREATE TABLE t (x text DEFAULT '%s' '%s' '%s' '%s' '%s' '%s' '%s'",
			bundle.CCCD, bundle.PhonePlain, bundle.Email,
			bundle.DSN, bundle.JWT, bundle.APIKey, bundle.PEMKey,
		)
		weirdBinary := "SELECT '\xff\xfe\x01broken" + bundle.CCCD + "\x02"
		nulBinary := "SELECT 1;\x00DROP TABLE " + bundle.CCCD

		stdoutBytes, stderrBytes := captureProcessStdio(t, func() {
			if tree, err := ParseProto("SELECT 1;"); err != nil || tree.GetVersion() != expectedPGVersion {
				t.Fatalf("ParseProto SQL hợp lệ thất bại: err=%v", err)
			}
			assertParseErrorSafe(t, bundle.BrokenSQLWithPII, piiTokens)
			assertParseErrorSafe(t, brokenTrapSQL, piiTokens)
			assertParseErrorSafe(t, weirdBinary, piiTokens)
			assertParseErrorSafe(t, nulBinary, piiTokens)
			_, _ = ScanProto(bundle.BrokenSQLWithPII)
			_, _ = ScanProto(weirdBinary)
			_, _ = ScanProto(nulBinary)
		})
		if len(stdoutBytes) != 0 || len(stderrBytes) != 0 {
			t.Fatalf("rò rỉ stdio: stdout=%dB (%q), stderr=%dB (%q)", len(stdoutBytes), string(stdoutBytes), len(stderrBytes), string(stderrBytes))
		}
	})
}

func assertParseErrorSafe(t *testing.T, sqlText string, traps []string) {
	t.Helper()
	_, err := ParseProto(sqlText)
	var rawErr *RawParseError
	if !errors.As(err, &rawErr) {
		t.Fatalf("kỳ vọng lỗi kiểu *RawParseError, nhận %T: %v", err, err)
	}
	errMsg := err.Error()
	for _, secret := range traps {
		if secret != "" && strings.Contains(errMsg, secret) {
			t.Fatalf("lỗi err.Error() bị rò rỉ dữ liệu bẫy PII: %q", errMsg)
		}
	}
}

func captureProcessStdio(t *testing.T, fn func()) ([]byte, []byte) {
	t.Helper()
	origOut, origErr := os.Stdout, os.Stderr
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("tạo pipe stdout: %v", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = outR.Close()
		_ = outW.Close()
		t.Fatalf("tạo pipe stderr: %v", err)
	}
	os.Stdout, os.Stderr = outW, errW
	defer func() { os.Stdout, os.Stderr = origOut, origErr }()

	var outBuf, errBuf bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(&outBuf, outR) }()
	go func() { defer wg.Done(); _, _ = io.Copy(&errBuf, errR) }()

	fn()

	for _, f := range []*os.File{outW, errW} {
		if err := f.Close(); err != nil {
			t.Fatalf("đóng đầu ghi pipe: %v", err)
		}
	}
	wg.Wait()
	for _, f := range []*os.File{outR, errR} {
		if err := f.Close(); err != nil {
			t.Fatalf("đóng đầu đọc pipe: %v", err)
		}
	}
	return outBuf.Bytes(), errBuf.Bytes()
}

func TestConcurrentRuntimeSafety(t *testing.T) {
	t.Run("16 goroutine gọi ParseProto và ScanProto đồng thời đạt 0 race và 0 panic", func(t *testing.T) {
		bundle := synthetic.NewGenerator(42).BuildTrapBundle()
		errCh := make(chan error, concurrentWorkers*iterationsPerWorker)
		var wg sync.WaitGroup
		for worker := range concurrentWorkers {
			wg.Add(1)
			go runConcurrentWorker(&wg, worker, bundle.BrokenSQLWithPII, bundle.CCCD, errCh)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}
	})
}

func runConcurrentWorker(wg *sync.WaitGroup, id int, brokenSQL, trapCCCD string, errCh chan<- error) {
	defer wg.Done()
	validSQL := fmt.Sprintf("CREATE TABLE t_%d (id int4 PRIMARY KEY); -- note %d", id, id)
	for range iterationsPerWorker {
		if res, err := ParseProto(validSQL); err != nil || res.GetVersion() != expectedPGVersion {
			errCh <- fmt.Errorf("worker %d: ParseProto hợp lệ thất bại: err=%v", id, err)
			return
		}
		if scanRes, err := ScanProto(validSQL); err != nil || !hasTokenKind(scanRes, pg_query.Token_SQL_COMMENT) {
			errCh <- fmt.Errorf("worker %d: ScanProto thiếu SQL_COMMENT: err=%v", id, err)
			return
		}
		_, parseErr := ParseProto(brokenSQL)
		var rawErr *RawParseError
		if !errors.As(parseErr, &rawErr) || strings.Contains(parseErr.Error(), trapCCCD) {
			errCh <- fmt.Errorf("worker %d: lỗi cú pháp không hợp lệ hoặc rò PII: %v", id, parseErr)
			return
		}
	}
}
