package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/pgparse"
	"github.com/nilgate/nilgate/internal/report"
)

const tc032ZeroWASMEnv = "NILGATE_TEST_TC032_ZERO_WASM"

func TestDBCmd_TC032_BlocksDSNAndZeroWASM(t *testing.T) {
	t.Run("TC-032: chặn mọi biến thể --dsn/--database-url và đối số vị trí với mã 2, 0 byte mật khẩu rò rỉ", func(t *testing.T) {
		secretPass := "S3cr3tPass_TC032"
		dsn := "postgresql://user:" + secretPass + "@prod.example.invalid:5432/app"
		cases := []struct {
			name     string
			args     []string
			wantCode string
		}{
			{"db check --dsn", []string{"db", "check", "--dsn", dsn}, ErrDBConnForbiddenInGate},
			{"db check --dsn=", []string{"db", "check", "--dsn=" + dsn}, ErrDBConnForbiddenInGate},
			{"db check --database-url=", []string{"db", "check", "--database-url=" + dsn}, ErrDBConnForbiddenInGate},
			{"db --dsn", []string{"db", "--dsn", dsn}, ErrDBConnForbiddenInGate},
			{"positional dsn", []string{"db", "check", dsn}, "ERR_CLI_INVALID_ARGS"},
			{"config with dsn", []string{"db", "check", "--config", "postgresql://u:" + secretPass + "@h.invalid/nilgate.yaml"}, "ERR_CONFIG_SCHEMA_INVALID"},
			{"unknown subcommand", []string{"db", "bogus"}, "ERR_CLI_INVALID_ARGS"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var out, errOut bytes.Buffer
				code := run(tc.args, &out, &errOut)
				if code != exitcode.ToolError {
					t.Fatalf("kỳ vọng exit=%d, nhận %d (stderr=%s)", exitcode.ToolError, code, errOut.String())
				}
				if !strings.Contains(errOut.String(), tc.wantCode) {
					t.Fatalf("stderr thiếu mã %s: %q", tc.wantCode, errOut.String())
				}
				if strings.Contains(out.String(), secretPass) || strings.Contains(errOut.String(), secretPass) {
					t.Fatalf("rò rỉ mật khẩu DSN ra stdout/stderr!")
				}
			})
		}
	})

	t.Run("TC-032: tiến trình bị chặn --dsn tốn 0 MB WASM (IsRuntimeInitialized == false)", func(t *testing.T) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestDBCmd_TC032_ZeroWASMHelper$", "-test.v")
		cmd.Env = append(os.Environ(), tc032ZeroWASMEnv+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("tiến trình con kiểm 0 MB WASM thất bại: %v\n%s", err, string(out))
		}
	})
}

func TestDBCmd_TC032_ZeroWASMHelper(t *testing.T) {
	if os.Getenv(tc032ZeroWASMEnv) != "1" {
		return
	}
	var out, errOut bytes.Buffer
	code := run([]string{"db", "check", "--dsn", "postgresql://u:S3cr3t@h.invalid/db"}, &out, &errOut)
	if code != exitcode.ToolError || !strings.Contains(errOut.String(), ErrDBConnForbiddenInGate) {
		t.Fatalf("bị chặn --dsn sai mã thoát hoặc thông điệp: code=%d stderr=%q", code, errOut.String())
	}
	if pgparse.IsRuntimeInitialized() {
		t.Fatal("runtime WASM không được khởi tạo khi lệnh bị chặn bởi --dsn")
	}
}

func TestDBCmd_EquivalencePassFailIncomplete(t *testing.T) {
	t.Run("nilgate db và nilgate db check cho kết quả giống nhau trên PASS (0), FAIL (1) và INCOMPLETE (3)", func(t *testing.T) {
		// 1. PASS (0) trên kho rỗng chưa có migration.
		emptyDir := t.TempDir()
		withWorkingDir(t, emptyDir, func() {
			for _, cmdArgs := range [][]string{{"db", "--no-diff", "--format", "json"}, {"db", "check", "--no-diff", "--format", "json"}} {
				var out, errOut bytes.Buffer
				if code := run(cmdArgs, &out, &errOut); code != exitcode.Pass {
					t.Fatalf("args=%v kỳ vọng PASS (0), nhận %d (stderr=%s)", cmdArgs, code, errOut.String())
				}
				var rep report.EvidenceReport
				if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.Status != report.StatusPass {
					t.Fatalf("args=%v báo cáo PASS không hợp lệ: err=%v status=%s", cmdArgs, err, rep.Status)
				}
			}
		})

		// 2. FAIL (1) với split-head + defaultMode: blocking.
		failDir := t.TempDir()
		writeCmdFile(t, failDir, "nilgate.yaml", "version: \"0\"\ndefaultMode: blocking\n")
		writeCmdFile(t, failDir, "drizzle/0000_a.sql", "CREATE TABLE a (id int4);\n")
		writeCmdFile(t, failDir, "drizzle/0001_b.sql", "CREATE TABLE b (id int4);\n")
		writeCmdFile(t, failDir, "drizzle/meta/0000_snapshot.json", `{"id":"id-a","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}`)
		writeCmdFile(t, failDir, "drizzle/meta/0001_snapshot.json", `{"id":"id-b","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}`)
		writeCmdFile(t, failDir, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_a","breakpoints":true},{"idx":1,"version":"7","when":2,"tag":"0001_b","breakpoints":true}]}`)
		withWorkingDir(t, failDir, func() {
			var out, errOut bytes.Buffer
			if code := run([]string{"db", "check", "--no-diff", "--format", "json"}, &out, &errOut); code != exitcode.Fail {
				t.Fatalf("split-head blocking phải trả FAIL (1), nhận %d (stderr=%s)", code, errOut.String())
			}
		})

		// 3. INCOMPLETE (3) với SQL lỗi cú pháp.
		incDir := t.TempDir()
		writeCmdFile(t, incDir, "drizzle/0000_bad.sql", "CREAT TABLE bad (id int4);\n")
		writeCmdFile(t, incDir, "drizzle/meta/0000_snapshot.json", `{"id":"id-a","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}`)
		writeCmdFile(t, incDir, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_bad","breakpoints":true}]}`)
		withWorkingDir(t, incDir, func() {
			var out, errOut bytes.Buffer
			if code := run([]string{"db", "--no-diff", "--format", "json"}, &out, &errOut); code != exitcode.Incomplete {
				t.Fatalf("SQL lỗi cú pháp phải trả INCOMPLETE (3), nhận %d (stderr=%s)", code, errOut.String())
			}
		})
	})
}

func withWorkingDir(t *testing.T, dir string, fn func()) {
	t.Helper()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatalf("lấy cwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir %s: %v", dir, err)
	}
	defer func() { _ = os.Chdir(orig) }()
	fn()
}

func writeCmdFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("tạo thư mục %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("ghi tệp %s: %v", full, err)
	}
}
