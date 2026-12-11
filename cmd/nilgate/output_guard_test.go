package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/redact"
	"github.com/nilgate/nilgate/internal/report"
)

type stubFindingPlugin struct {
	name     string
	findings []report.Finding
}

func (s stubFindingPlugin) Name() string { return s.name }
func (s stubFindingPlugin) Run(_ context.Context, _ engine.RunRequest) engine.GroupResult {
	return engine.GroupResult{Group: s.name, Findings: s.findings}
}

func TestTC009CLICanaryFailureSuppressesAllReportOutput(t *testing.T) {
	t.Run("TC-009 CLI: CanaryGate thất bại không in báo cáo ra stdout hay tệp --output và thoát mã 2", func(t *testing.T) {
		dir := t.TempDir()
		origWD, _ := os.Getwd()
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}

		origFactory := newKernel
		t.Cleanup(func() { newKernel = origFactory })
		newKernel = func() *engine.Engine {
			eng := engine.New()
			eng.SetCanaryCheck(func(_ *redact.Redactor, _ *report.EvidenceReport) bool { return false })
			eng.Register(stubFindingPlugin{
				name: "db",
				findings: []report.Finding{
					{RuleID: "NG-DB-DRZ-002", Severity: report.SeverityError, Location: report.Location{File: "a.sql", StartLine: 1}, Message: "DO_NOT_LEAK_FINDING"},
				},
			})
			return eng
		}

		var out, errOut bytes.Buffer
		outFile := filepath.Join(dir, "suppressed.json")
		code := run([]string{"db", "--no-diff", "--format", "json", "--output", outFile}, &out, &errOut)
		if code != exitcode.ToolError {
			t.Fatalf("kỳ vọng mã thoát 2, nhận %d", code)
		}
		if !strings.Contains(errOut.String(), engine.ErrCodeRedactionCanaryFailed) {
			t.Fatalf("stderr phải chứa %s, nhận: %s", engine.ErrCodeRedactionCanaryFailed, errOut.String())
		}
		if out.Len() != 0 || strings.Contains(errOut.String(), "DO_NOT_LEAK_FINDING") {
			t.Fatalf("rò rỉ nội dung báo cáo khi canary thất bại: stdout=%q stderr=%q", out.String(), errOut.String())
		}
		if _, err := os.Stat(outFile); !os.IsNotExist(err) {
			t.Fatalf("tệp --output không được tạo khi CanaryGate thất bại")
		}
	})
}

func TestTC012OutputGuardRejectsSymlinkAndTrackedFiles(t *testing.T) {
	t.Run("TC-012: từ chối ghi đè qua symlink out.json -> drizzle/0001.sql với ERR_UNSAFE_OUTPUT_PATH và bảo toàn tệp đích", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "drizzle"), 0o700); err != nil {
			t.Fatal(err)
		}
		origSQL := "CREATE TABLE users (id int);\n"
		targetSQL := filepath.Join(dir, "drizzle", "0001.sql")
		if err := os.WriteFile(targetSQL, []byte(origSQL), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("drizzle", "0001.sql"), filepath.Join(dir, "out.json")); err != nil {
			t.Fatal(err)
		}

		origWD, _ := os.Getwd()
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}

		var out, errOut bytes.Buffer
		code := run([]string{"db", "--no-diff", "--format", "json", "--output", "out.json"}, &out, &errOut)
		if code != exitcode.ToolError || !strings.Contains(errOut.String(), "ERR_UNSAFE_OUTPUT_PATH") {
			t.Fatalf("kỳ vọng mã thoát 2 và ERR_UNSAFE_OUTPUT_PATH, nhận code=%d stderr=%s", code, errOut.String())
		}
		after, err := os.ReadFile(targetSQL)
		if err != nil || string(after) != origSQL {
			t.Fatalf("nội dung drizzle/0001.sql bị thay đổi sau khi từ chối symlink: %q", string(after))
		}
	})
}

func TestOutputGuardParentSymlinkTrackedAndValidAtomicWrite(t *testing.T) {
	t.Run("từ chối symlink thư mục cha, tệp git-tracked và .git/HEAD với ERR_UNSAFE_OUTPUT_PATH", func(t *testing.T) {
		dir := setupMainGitRepo(t, "version: \"0\"\n")
		if err := os.MkdirAll(filepath.Join(dir, "realdir"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("realdir", filepath.Join(dir, "symdir")); err != nil {
			t.Fatal(err)
		}
		origWD, _ := os.Getwd()
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}

		for _, badOut := range []string{"symdir/out.json", "nilgate.yaml", ".git/HEAD", "drizzle/0001.sql"} {
			var out, errOut bytes.Buffer
			c := run([]string{"db", "--no-diff", "--format", "json", "--output", badOut}, &out, &errOut)
			if c != exitcode.ToolError || !strings.Contains(errOut.String(), ErrCodeUnsafeOutputPath) {
				t.Fatalf("--output %q phải trả mã 2 và %s, nhận code=%d stderr=%s", badOut, ErrCodeUnsafeOutputPath, c, errOut.String())
			}
		}
	})

	t.Run("đường dẫn hợp lệ --output out/report.json tạo thư mục và ghi nguyên tử quyền 0600", func(t *testing.T) {
		dir := t.TempDir()
		origWD, _ := os.Getwd()
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}

		var out, errOut bytes.Buffer
		code := run([]string{"db", "--no-diff", "--format", "json", "--output", "out/report.json"}, &out, &errOut)
		if code != exitcode.Pass {
			t.Fatalf("kỳ vọng mã thoát 0 (db plugin PASS trên kho trống), nhận code=%d stderr=%s", code, errOut.String())
		}
		info, err := os.Stat(filepath.Join(dir, "out", "report.json"))
		if err != nil {
			t.Fatalf("không tìm thấy tệp out/report.json: %v", err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("kỳ vọng quyền tệp 0600, nhận %o", info.Mode().Perm())
		}
	})
}

func runGuardGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@e.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@e.com")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v thất bại: %v\n%s", args, err, string(out))
	}
}

func TestOutputGuardDeepExternalSymlinkSubdirAndCaseInsensitiveTracked(t *testing.T) {
	t.Run("chặn symlink tổ tiên bậc >= 2 ngoài workDir và dangling symlink nút lá", func(t *testing.T) {
		repo := setupMainGitRepo(t, "version: \"0\"\n")
		ext := t.TempDir()
		realExt := filepath.Join(ext, "real")
		if err := os.MkdirAll(realExt, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(repo, filepath.Join(ext, "link_to_repo")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realExt, filepath.Join(ext, "symdir")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/nonexistent/file.json", filepath.Join(repo, "dangling.json")); err != nil {
			t.Fatal(err)
		}

		for _, target := range []string{
			filepath.Join(ext, "link_to_repo", "drizzle", "0001.sql"),
			filepath.Join(ext, "symdir", "sub", "out.json"),
			filepath.Join(repo, "dangling.json"),
		} {
			err := writeReportSafely(repo, target, []byte(`{"ok":true}`))
			if err == nil || !strings.Contains(err.Error(), ErrCodeUnsafeOutputPath) {
				t.Fatalf("phải từ chối %q với %s, nhận: %v", target, ErrCodeUnsafeOutputPath, err)
			}
		}
		if _, err := os.Stat(filepath.Join(realExt, "sub")); !os.IsNotExist(err) {
			t.Fatalf("không được phép tạo thư mục sub xuyên qua symlink ngoài workDir")
		}
	})
}

func TestOutputGuardSubdirAndCaseInsensitiveTracked(t *testing.T) {
	t.Run("chặn ghi đè tệp git-tracked từ thư mục con (../) và qua biến thể hoa/thường README.MD", func(t *testing.T) {
		repo := setupMainGitRepo(t, "version: \"0\"\n")
		for rel, content := range map[string]string{
			"README.md":                  "keep me\n",
			"drizzle/meta/_journal.json": "{}\n",
		} {
			full := filepath.Join(repo, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		runGuardGit(t, repo, "add", "README.md", "drizzle/meta/_journal.json")
		runGuardGit(t, repo, "commit", "-m", "thêm tệp git-tracked")

		subDir := filepath.Join(repo, "sub")
		if err := os.MkdirAll(subDir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			wd, out string
		}{
			{repo, "README.MD"},
			{subDir, "../drizzle/meta/_journal.json"},
			{subDir, "../.git/HEAD"},
		} {
			err := writeReportSafely(tc.wd, tc.out, []byte(`{"x":1}`))
			if err == nil || !strings.Contains(err.Error(), ErrCodeUnsafeOutputPath) {
				t.Fatalf("wd=%q out=%q phải trả %s, nhận: %v", tc.wd, tc.out, ErrCodeUnsafeOutputPath, err)
			}
		}
		if raw, err := os.ReadFile(filepath.Join(repo, "README.md")); err != nil || string(raw) != "keep me\n" {
			t.Fatalf("README.md đã bị ghi đè qua biến thể hoa/thường: %q", string(raw))
		}
	})
}
