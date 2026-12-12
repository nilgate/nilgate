package engine

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/report"
)

type mockPlugin struct {
	name   string
	result GroupResult
}

func (m mockPlugin) Name() string { return m.name }
func (m mockPlugin) Run(_ context.Context, _ RunRequest) GroupResult {
	return m.result
}

func setupEngineMockDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	sqlFile := filepath.Join(dir, "0001_test.sql")
	if err := os.WriteFile(sqlFile, []byte("-- nilgate-ignore: NG-MOCK-SUP reason=\"verified safe\"\nSELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-MOCK-BLK:\n    mode: blocking\n  NG-MOCK-SUP:\n    mode: blocking\n  NG-MOCK-OFF:\n    mode: off\n"
	if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestEngineAdvisoryFirstBlockingSuppressionAndRedaction(t *testing.T) {
	t.Run("advisory kèm blocking đã miễn trừ trả PASS và che lọc bí mật", func(t *testing.T) {
		dir := setupEngineMockDir(t)
		eng := New()
		eng.Register(mockPlugin{
			name: "mock",
			result: GroupResult{
				Group: "mock",
				Findings: []report.Finding{
					{RuleID: "NG-MOCK-ADV", Severity: report.SeverityWarning, Location: report.Location{File: "0001_test.sql", StartLine: 1}, Message: "Advisory with leaked key sk-live-secret-1234567890"},
					{RuleID: "NG-MOCK-SUP", Severity: report.SeverityError, Location: report.Location{File: "0001_test.sql", StartLine: 2}, Message: "Suppressed blocking finding"},
					{RuleID: "NG-MOCK-OFF", Severity: report.SeverityInfo, Location: report.Location{File: "0001_test.sql", StartLine: 2}, Message: "Disabled rule"},
				},
			},
		})
		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, DisableDiff: true, Groups: []string{"mock"}})
		if err != nil {
			t.Fatalf("Execute thất bại: %v", err)
		}
		if rep.ExitCode != exitcode.Pass || rep.Status != report.StatusPass || !rep.Redaction.CanaryPassed {
			t.Fatalf("kỳ vọng PASS (0) và CanaryPassed=true, nhận status=%s exit=%d", rep.Status, rep.ExitCode)
		}
		if len(rep.Findings) != 2 || strings.Contains(rep.Findings[0].Message, "sk-live-secret-1234567890") || !rep.Findings[1].Suppressed {
			t.Fatalf("kết quả lọc/miễn trừ không đúng: %+v", rep.Findings)
		}
	})
}

func TestEnginePrecedenceErrorIncompleteAndDiffScope(t *testing.T) {
	t.Run("blocking ưu tiên hơn INCOMPLETE theo thứ tự 1 > 3", func(t *testing.T) {
		dir := setupEngineMockDir(t)
		eng := New()
		eng.Register(mockPlugin{
			name: "mock-fail",
			result: GroupResult{
				Group:    "mock-fail",
				Findings: []report.Finding{{RuleID: "NG-MOCK-BLK", Severity: report.SeverityError, Location: report.Location{File: "0001_test.sql", StartLine: 2}, Message: "Active blocking finding"}},
			},
		})
		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, DisableDiff: true, Groups: []string{"db", "mock-fail"}})
		if err != nil || rep.ExitCode != exitcode.Fail || rep.Status != report.StatusFail {
			t.Fatalf("kỳ vọng FAIL (1) ưu tiên hơn INCOMPLETE (3), nhận err=%v status=%s exit=%d", err, rep.Status, rep.ExitCode)
		}
	})

	t.Run("lỗi plugin trả mã 2 còn plugin INCOMPLETE hoặc lỗi diff-scope trả mã 3", func(t *testing.T) {
		dir := setupEngineMockDir(t)
		eng := New()
		eng.Register(mockPlugin{name: "inc", result: GroupResult{Group: "inc", Incomplete: true}})
		eng.Register(mockPlugin{name: "errgrp", result: GroupResult{Group: "errgrp", Err: errors.New("boom")}})

		repInc, err := eng.Execute(context.Background(), Options{WorkDir: dir, DiffBaseRef: "origin/missing", Groups: []string{"inc"}})
		if err != nil || repInc.ExitCode != exitcode.Incomplete || repInc.Status != report.StatusIncomplete {
			t.Fatalf("kỳ vọng INCOMPLETE (3), nhận err=%v status=%s exit=%d", err, repInc.Status, repInc.ExitCode)
		}
		repErr, err := eng.Execute(context.Background(), Options{WorkDir: dir, DisableDiff: true, Groups: []string{"inc", "errgrp"}})
		if err != nil || repErr.ExitCode != exitcode.ToolError {
			t.Fatalf("kỳ vọng mã thoát 2 khi plugin trả lỗi, nhận err=%v exit=%d", err, repErr.ExitCode)
		}
	})
}

func runEngineGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=tester",
		"GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=tester",
		"GIT_COMMITTER_EMAIL=tester@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v thất bại: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func setupEngineGitRepo(t *testing.T, cfgYAML string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	runEngineGit(t, dir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	runEngineGit(t, dir, "add", "nilgate.yaml")
	runEngineGit(t, dir, "commit", "-m", "chính sách chuẩn trên main")
	return dir, runEngineGit(t, dir, "rev-parse", "main^{commit}")
}

func TestEngineEmitsPolicyTamperFindingWithoutFailingExitCode(t *testing.T) {
	t.Run("PR sửa chính sách sinh NG-CORE-POL-001 mức info advisory và giữ PASS", func(t *testing.T) {
		baseYAML := "version: \"0\"\nlang: en\ndefaultMode: advisory\nrules:\n  NG-DB-DRZ-003:\n    mode: blocking\ngroups:\n  db:\n    squawk:\n      enabled: true\n"
		dir, baseSHA := setupEngineGitRepo(t, baseYAML)

		tampered := strings.Replace(baseYAML, "enabled: true", "enabled: false", 1)
		if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(tampered), 0o600); err != nil {
			t.Fatal(err)
		}

		eng := New()
		eng.Register(mockPlugin{name: "mock", result: GroupResult{Group: "mock"}})
		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", DisableDiff: true, Groups: []string{"mock"}})
		if err != nil {
			t.Fatalf("Execute thất bại: %v", err)
		}
		if rep.ExitCode != exitcode.Pass || rep.Status != report.StatusPass || rep.PolicySource != "git:"+baseSHA {
			t.Fatalf("sai trạng thái hoặc policySource: status=%s exit=%d source=%s", rep.Status, rep.ExitCode, rep.PolicySource)
		}
		if len(rep.Findings) != 1 {
			t.Fatalf("kỳ vọng đúng 1 finding NG-CORE-POL-001, nhận %d: %+v", len(rep.Findings), rep.Findings)
		}
		f := rep.Findings[0]
		if f.RuleID != "NG-CORE-POL-001" || f.Group != "core" || f.Severity != report.SeverityInfo || f.Mode != "advisory" || f.Location.File != "nilgate.yaml" || f.DocsURL != "https://nilgate.ap.vn/docs/rules/ng-core-pol-001" {
			t.Fatalf("finding NG-CORE-POL-001 sai siêu dữ liệu: %+v", f)
		}
	})
}

func TestEngineLangOnlyNoTamperAndUnresolvableBaseError(t *testing.T) {
	t.Run("chỉ đổi lang không sinh NG-CORE-POL-001", func(t *testing.T) {
		baseYAML := "version: \"0\"\nlang: en\ndefaultMode: advisory\nrules:\n  NG-DB-DRZ-003:\n    mode: blocking\n"
		dir, _ := setupEngineGitRepo(t, baseYAML)
		if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(strings.Replace(baseYAML, "lang: en", "lang: vi", 1)), 0o600); err != nil {
			t.Fatal(err)
		}

		eng := New()
		eng.Register(mockPlugin{name: "mock", result: GroupResult{Group: "mock"}})
		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", DisableDiff: true, Groups: []string{"mock"}})
		if err != nil || len(rep.Findings) != 0 {
			t.Fatalf("chỉ đổi lang không được sinh tamper finding, nhận err=%v findings=%+v", err, rep.Findings)
		}
	})

	t.Run("trustedBaseRef không tồn tại trả ERR_POLICY_BASE_UNRESOLVABLE trước pha phân tích", func(t *testing.T) {
		dir, _ := setupEngineGitRepo(t, "version: \"0\"\n")
		eng := New()
		_, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "origin/missing-branch", DisableDiff: true, Groups: []string{"mock"}})
		if err == nil || !strings.Contains(err.Error(), "ERR_POLICY_BASE_UNRESOLVABLE") {
			t.Fatalf("kỳ vọng lỗi ERR_POLICY_BASE_UNRESOLVABLE, nhận: %v", err)
		}
	})
}

func TestEngineTC003ClockOverrideAndBilingualDeterminism(t *testing.T) {
	t.Run("ghi đè đồng hồ khi có TrustedBaseRef trả ERR_CLOCK_OVERRIDE_FORBIDDEN", func(t *testing.T) {
		dir, _ := setupEngineGitRepo(t, "version: \"0\"\n")
		eng := New()
		for _, val := range []string{"2020-01-01T00:00:00Z", "   "} {
			_, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", EvalTimeOverride: val, DisableDiff: true, Groups: []string{"mock"}})
			if err == nil || !strings.Contains(err.Error(), "ERR_CLOCK_OVERRIDE_FORBIDDEN") {
				t.Fatalf("kỳ vọng ERR_CLOCK_OVERRIDE_FORBIDDEN cho %q, nhận: %v", val, err)
			}
		}
	})

	t.Run("ghi đè đồng hồ khi không khóa base chấp nhận RFC3339 và từ chối định dạng sai", func(t *testing.T) {
		dir := setupEngineMockDir(t)
		eng := New()
		eng.Register(mockPlugin{name: "mock", result: GroupResult{Group: "mock"}})

		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, EvalTimeOverride: "2026-12-10T14:00:00Z", DisableDiff: true, Groups: []string{"mock"}})
		if err != nil || rep.GeneratedAt != "2026-12-10T14:00:00Z" {
			t.Fatalf("kỳ vọng GeneratedAt ghim cứng RFC3339, nhận err=%v at=%q", err, rep.GeneratedAt)
		}
		for _, bad := range []string{"not-a-time", "   "} {
			if _, err := eng.Execute(context.Background(), Options{WorkDir: dir, EvalTimeOverride: bad, DisableDiff: true}); err == nil || !strings.Contains(err.Error(), "ERR_CONFIG_SCHEMA_INVALID") {
				t.Fatalf("kỳ vọng ERR_CONFIG_SCHEMA_INVALID cho EvalTimeOverride %q, nhận: %v", bad, err)
			}
		}
	})

	t.Run("chạy cùng kịch bản với Lang en và vi giữ nguyên PolicyDigest và đổi bản tin NG-CORE-POL-001", func(t *testing.T) {
		dir, _ := setupEngineGitRepo(t, "version: \"0\"\nlang: en\ndefaultMode: blocking\n")
		if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte("version: \"0\"\nlang: en\ndefaultMode: advisory\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		eng := New()
		eng.Register(mockPlugin{name: "mock", result: GroupResult{Group: "mock"}})

		repEN, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", Lang: "en", DisableDiff: true, Groups: []string{"mock"}})
		if err != nil {
			t.Fatalf("Execute en thất bại: %v", err)
		}
		repVI, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", Lang: "vi", DisableDiff: true, Groups: []string{"mock"}})
		if err != nil {
			t.Fatalf("Execute vi thất bại: %v", err)
		}
		if repEN.PolicyDigest != repVI.PolicyDigest || repEN.ExitCode != repVI.ExitCode || repEN.Findings[0].RuleID != repVI.Findings[0].RuleID || repEN.Findings[0].Location != repVI.Findings[0].Location {
			t.Fatalf("kết quả cốt lõi bị lệch giữa en và vi")
		}
		if repEN.Findings[0].Message == repVI.Findings[0].Message || repVI.EffectiveLang != "vi" {
			t.Fatalf("bản tin chưa chuyển sang Tiếng Việt: en=%q vi=%q", repEN.Findings[0].Message, repVI.Findings[0].Message)
		}
	})
}
