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
	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/version"
)

func TestRunHelpAndVersion(t *testing.T) {
	var out, errOut bytes.Buffer

	if code := run([]string{"--help"}, &out, &errOut); code != exitcode.Pass {
		t.Fatalf("--help exit=%d, want %d", code, exitcode.Pass)
	}
	if !strings.Contains(out.String(), "Exit codes (precedence 2 > 1 > 3 > 0)") {
		t.Fatalf("unexpected help output: %s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"version", "--json"}, &out, &errOut); code != exitcode.Pass {
		t.Fatalf("version --json exit=%d, want %d (stderr=%s)", code, exitcode.Pass, errOut.String())
	}
	var info version.Info
	if err := json.Unmarshal(out.Bytes(), &info); err != nil {
		t.Fatalf("invalid version json: %v", err)
	}
	if info.Version == "" || info.GoVersion == "" {
		t.Fatalf("incomplete version info: %+v", info)
	}
}

func TestRunConfigValidateDefault(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"config", "validate", "--json"}, &out, &errOut)
	if code != exitcode.Pass {
		t.Fatalf("config validate exit=%d, want 0 (stderr=%s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"policyDigest": "sha256:`) {
		t.Fatalf("expected policyDigest in output: %s", out.String())
	}
}

func TestRunPlannedSubcommandEmitsEvidenceReportIncomplete(t *testing.T) {
	for _, cmd := range []string{"db", "web", "trust", "ops", "ai"} {
		var out, errOut bytes.Buffer
		code := run([]string{cmd, "--format", "json"}, &out, &errOut)
		if code != exitcode.Incomplete {
			t.Errorf("command %q exit=%d, want %d (INCOMPLETE)", cmd, code, exitcode.Incomplete)
		}
		var rep report.EvidenceReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Errorf("command %q did not emit valid EvidenceReport JSON: %v (out=%s)", cmd, err, out.String())
			continue
		}
		if rep.Status != report.StatusIncomplete || !rep.Redaction.CanaryPassed {
			t.Errorf("command %q unexpected report status=%s canary=%v", cmd, rep.Status, rep.Redaction.CanaryPassed)
		}
	}
}

func TestRunUnknownCommandReturnsToolError(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"does-not-exist"}, &out, &errOut); code != exitcode.ToolError {
		t.Fatalf("unknown command exit=%d, want %d", code, exitcode.ToolError)
	}
}

func setupMainGitRepo(t *testing.T, baseYAML string) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v thất bại: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(baseYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "nilgate.yaml")
	runGit("commit", "-m", "chính sách chuẩn trên main")
	return dir
}

func TestRunTC003ClockOverrideForbiddenWithPolicyBase(t *testing.T) {
	t.Run("truyền --eval-time kèm --policy-base bị chặn với ERR_CLOCK_OVERRIDE_FORBIDDEN và mã 2", func(t *testing.T) {
		dir := setupMainGitRepo(t, "version: \"0\"\ndefaultMode: advisory\n")
		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}

		var out, errOut bytes.Buffer
		code := run([]string{"db", "--policy-base", "main", "--eval-time", "2020-01-01T00:00:00Z", "--no-diff"}, &out, &errOut)
		if code != exitcode.ToolError || !strings.Contains(errOut.String(), "ERR_CLOCK_OVERRIDE_FORBIDDEN") {
			t.Fatalf("kỳ vọng mã 2 và ERR_CLOCK_OVERRIDE_FORBIDDEN, nhận code=%d stderr=%s", code, errOut.String())
		}

		for _, val := range []string{"", "   "} {
			out.Reset()
			errOut.Reset()
			c1 := run([]string{"db", "--policy-base", "main", "--eval-time", val, "--no-diff"}, &out, &errOut)
			if c1 != exitcode.ToolError || !strings.Contains(errOut.String(), "ERR_CLOCK_OVERRIDE_FORBIDDEN") {
				t.Fatalf("--eval-time %q kèm --policy-base phải trả mã 2 và ERR_CLOCK_OVERRIDE_FORBIDDEN, nhận code=%d stderr=%s", val, c1, errOut.String())
			}
			out.Reset()
			errOut.Reset()
			c2 := run([]string{"db", "--eval-time", val, "--no-diff"}, &out, &errOut)
			if c2 != exitcode.ToolError || !strings.Contains(errOut.String(), "ERR_CONFIG_SCHEMA_INVALID") {
				t.Fatalf("--eval-time %q không có --policy-base phải trả mã 2 và ERR_CONFIG_SCHEMA_INVALID, nhận code=%d stderr=%s", val, c2, errOut.String())
			}
		}

		out.Reset()
		errOut.Reset()
		if code := run([]string{"db", "--lang", "", "--no-diff"}, &out, &errOut); code != exitcode.ToolError {
			t.Fatalf("--lang rỗng tường minh phải trả mã thoát 2, nhận %d", code)
		}
	})
}

func TestRunTC003BilingualDeterminismCLI(t *testing.T) {
	t.Run("chạy --lang en và --lang vi trùng 100% PolicyDigest/RuleID/vị trí/mã thoát và đổi ngôn ngữ hiển thị", func(t *testing.T) {
		dir := setupMainGitRepo(t, "version: \"0\"\nlang: en\ndefaultMode: blocking\n")
		if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte("version: \"0\"\nlang: en\ndefaultMode: advisory\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}

		var outEN, errEN, outVI, errVI bytes.Buffer
		codeEN := run([]string{"db", "--policy-base", "main", "--no-diff", "--format", "json", "--lang", "en"}, &outEN, &errEN)
		codeVI := run([]string{"db", "--policy-base", "main", "--no-diff", "--format", "json", "--lang", "vi"}, &outVI, &errVI)
		if codeEN != codeVI {
			t.Fatalf("mã thoát khác nhau giữa en=%d và vi=%d", codeEN, codeVI)
		}
		var repEN, repVI report.EvidenceReport
		if err := json.Unmarshal(outEN.Bytes(), &repEN); err != nil {
			t.Fatalf("giải mã JSON bản en thất bại: %v", err)
		}
		if err := json.Unmarshal(outVI.Bytes(), &repVI); err != nil {
			t.Fatalf("giải mã JSON bản vi thất bại: %v", err)
		}
		if repEN.PolicyDigest != repVI.PolicyDigest || len(repEN.Findings) != 1 || len(repVI.Findings) != 1 {
			t.Fatalf("PolicyDigest hoặc số lượng finding lệch nhau: en=%+v vi=%+v", repEN, repVI)
		}
		if repEN.Findings[0].RuleID != repVI.Findings[0].RuleID || repEN.Findings[0].Location != repVI.Findings[0].Location {
			t.Fatalf("RuleID hoặc Location lệch nhau giữa en và vi")
		}
		if repEN.Findings[0].Message == repVI.Findings[0].Message || repEN.Findings[0].SafeFixHint == repVI.Findings[0].SafeFixHint {
			t.Fatalf("Message/SafeFixHint chưa chuyển sang Tiếng Việt: en=%q vi=%q", repEN.Findings[0].Message, repVI.Findings[0].Message)
		}
	})

	t.Run("không truyền --lang sẽ kế thừa lang vi từ nilgate.yaml cho RenderText", func(t *testing.T) {
		dir := setupMainGitRepo(t, "version: \"0\"\nlang: vi\ndefaultMode: advisory\n")
		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}

		var out, errOut bytes.Buffer
		_ = run([]string{"db", "--no-diff", "--format", "text"}, &out, &errOut)
		if !strings.Contains(out.String(), "mã thoát=") {
			t.Fatalf("kỳ vọng kế thừa lang: vi từ nilgate.yaml khi không truyền --lang, nhận: %s", out.String())
		}
	})
}
