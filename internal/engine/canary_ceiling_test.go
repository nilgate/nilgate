package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/config"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/redact"
	"github.com/nilgate/nilgate/internal/report"
)

func TestTC009CanaryGateWipesFindingsAndReturnsToolError(t *testing.T) {
	t.Run("TC-009: canaryPassed=false xóa trắng 5 Findings và IncompleteReason rồi trả ERR_REDACTION_CANARY_FAILED mã 2", func(t *testing.T) {
		dir := setupEngineMockDir(t)
		eng := New()
		eng.SetCanaryCheck(func(_ *redact.Redactor, _ *report.EvidenceReport) bool { return false })

		fiveFindings := make([]report.Finding, 5)
		for i := range fiveFindings {
			fiveFindings[i] = report.Finding{
				RuleID:   "NG-MOCK-BLK",
				Severity: report.SeverityError,
				Location: report.Location{File: "0001_test.sql", StartLine: i + 1},
				Message:  "sensitive finding payload",
			}
		}
		eng.Register(mockPlugin{
			name: "db",
			result: GroupResult{
				Group:            "db",
				Incomplete:       true,
				IncompleteReason: "partial failure details",
				Findings:         fiveFindings,
			},
		})

		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, DisableDiff: true, Groups: []string{"db"}})
		if !errors.Is(err, ErrRedactionCanaryFailed) || !strings.Contains(err.Error(), ErrCodeRedactionCanaryFailed) {
			t.Fatalf("kỳ vọng lỗi %s, nhận: %v", ErrCodeRedactionCanaryFailed, err)
		}
		if rep == nil || rep.Redaction.CanaryPassed || rep.ExitCode != exitcode.ToolError {
			t.Fatalf("kỳ vọng CanaryPassed=false và ExitCode=2, nhận: %+v", rep)
		}
		if len(rep.Findings) != 0 || rep.IncompleteReason != "" {
			t.Fatalf("CanaryGate phải xóa trắng Findings và IncompleteReason, nhận findings=%d reason=%q", len(rep.Findings), rep.IncompleteReason)
		}
	})

	t.Run("ClampRuleMode kẹp đúng trần cho NG-CORE-POL-001 và giữ nguyên quy tắc trần blocking", func(t *testing.T) {
		if got := ClampRuleMode(config.RulePolicyTamper, config.ModeBlocking); got != config.ModeAdvisory {
			t.Fatalf("NG-CORE-POL-001 phải bị kẹp về advisory, nhận %s", got)
		}
		if got := ClampRuleMode(config.RulePolicyTamper, config.ModeOff); got != config.ModeOff {
			t.Fatalf("NG-CORE-POL-001 ở mode off phải giữ off, nhận %s", got)
		}
		if got := ClampRuleMode("NG-DB-DRZ-002", config.ModeBlocking); got != config.ModeBlocking {
			t.Fatalf("quy tắc thông thường phải giữ blocking, nhận %s", got)
		}
		if got := ClampRuleMode("NG-DB-DRZ-002", ""); got != config.ModeAdvisory {
			t.Fatalf("mode rỗng phải chuẩn hóa về advisory, nhận %q", got)
		}
	})
}

func TestRealTamperFindingRespectsEffectiveModeAndCeiling(t *testing.T) {
	t.Run("TamperFinding thật từ nhánh chuẩn đặt blocking vẫn bị kẹp cứng advisory và trả PASS", func(t *testing.T) {
		baseYAML := "version: \"0\"\ndefaultMode: blocking\nrules:\n  NG-CORE-POL-001:\n    mode: blocking\n"
		dir, _ := setupEngineGitRepo(t, baseYAML)
		if err := os.Remove(filepath.Join(dir, "nilgate.yaml")); err != nil {
			t.Fatal(err)
		}
		eng := New()
		eng.Register(mockPlugin{name: "db", result: GroupResult{Group: "db"}})
		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", DisableDiff: true, Groups: []string{"db"}})
		if err != nil || rep.ExitCode != exitcode.Pass || len(rep.Findings) != 1 || rep.Findings[0].Mode != "advisory" {
			t.Fatalf("TamperFinding thật phải bị kẹp advisory và PASS, nhận err=%v exit=%d findings=%+v", err, rep.ExitCode, rep.Findings)
		}
	})

	t.Run("TamperFinding thật bị ẩn khi nhánh chuẩn đặt NG-CORE-POL-001 ở chế độ off", func(t *testing.T) {
		baseYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-CORE-POL-001:\n    mode: off\n"
		dir, _ := setupEngineGitRepo(t, baseYAML)
		if err := os.Remove(filepath.Join(dir, "nilgate.yaml")); err != nil {
			t.Fatal(err)
		}
		eng := New()
		eng.Register(mockPlugin{name: "db", result: GroupResult{Group: "db"}})
		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", DisableDiff: true, Groups: []string{"db"}})
		if err != nil || rep.ExitCode != exitcode.Pass || len(rep.Findings) != 0 {
			t.Fatalf("TamperFinding thật phải bị ẩn khi base đặt mode=off, nhận err=%v exit=%d findings=%+v", err, rep.ExitCode, rep.Findings)
		}
	})
}

func TestTC010ModeCeilingClampsPolicyTamperAndPreservesIncompleteReason(t *testing.T) {
	t.Run("TC-010: kẹp cứng NG-CORE-POL-001 ở advisory ngay cả khi cấu hình nâng lên blocking", func(t *testing.T) {
		baseYAML := "version: \"0\"\ndefaultMode: blocking\nrules:\n  NG-CORE-POL-001:\n    mode: blocking\n  NG-DB-DRZ-002:\n    mode: blocking\n"
		dir, _ := setupEngineGitRepo(t, baseYAML)

		eng := New()
		eng.Register(mockPlugin{
			name: "core-sim",
			result: GroupResult{
				Group: "core-sim",
				Findings: []report.Finding{
					{
						RuleID:   "NG-CORE-POL-001",
						Severity: report.SeverityInfo,
						Location: report.Location{File: "nilgate.yaml"},
						Message:  "Policy tamper notice",
					},
				},
			},
		})

		rep, err := eng.Execute(context.Background(), Options{
			WorkDir:        dir,
			TrustedBaseRef: "main",
			DisableDiff:    true,
			Groups:         []string{"core-sim"},
		})
		if err != nil {
			t.Fatalf("Execute thất bại: %v", err)
		}
		if rep.ExitCode != exitcode.Pass || rep.Status != report.StatusPass {
			t.Fatalf("NG-CORE-POL-001 bị kẹp advisory phải trả PASS (0), nhận status=%s exit=%d", rep.Status, rep.ExitCode)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].Mode != "advisory" {
			t.Fatalf("NG-CORE-POL-001 phải bị kẹp mode=advisory, nhận: %+v", rep.Findings)
		}
	})
}

func TestTC010FailPreservesIncompleteReason(t *testing.T) {
	t.Run("TC-010: có đồng thời blocking và INCOMPLETE trả FAIL (1) nhưng giữ nguyên IncompleteReason", func(t *testing.T) {
		dir := setupEngineMockDir(t)
		eng := New()
		eng.Register(mockPlugin{
			name: "db",
			result: GroupResult{
				Group:            "db",
				Incomplete:       true,
				IncompleteReason: "dynamic DDL block unsupported",
				Findings: []report.Finding{
					{RuleID: "NG-MOCK-BLK", Severity: report.SeverityError, Location: report.Location{File: "0001_test.sql", StartLine: 2}, Message: "blocking violation"},
				},
			},
		})

		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, DisableDiff: true, Groups: []string{"db"}})
		if err != nil {
			t.Fatalf("Execute thất bại: %v", err)
		}
		if rep.ExitCode != exitcode.Fail || rep.Status != report.StatusFail {
			t.Fatalf("kỳ vọng FAIL (1), nhận status=%s exit=%d", rep.Status, rep.ExitCode)
		}
		if rep.IncompleteReason == "" {
			t.Fatalf("phải giữ nguyên IncompleteReason khi phán quyết tổng là FAIL (1)")
		}
	})
}

func TestTC011DefaultAdvisoryIncompleteNeverReturnsPass(t *testing.T) {
	t.Run("TC-011: không có nilgate.yaml (advisory mặc định) nhưng gặp INCOMPLETE phải trả mã 3", func(t *testing.T) {
		dir := t.TempDir()
		eng := New()
		eng.Register(mockPlugin{
			name: "db",
			result: GroupResult{
				Group:            "db",
				Incomplete:       true,
				IncompleteReason: "sql syntax error at line 1",
			},
		})
		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, DisableDiff: true, Groups: []string{"db"}})
		if err != nil {
			t.Fatalf("Execute thất bại: %v", err)
		}
		if rep.Status != report.StatusIncomplete || rep.ExitCode != exitcode.Incomplete {
			t.Fatalf("INCOMPLETE tuyệt đối không được trả PASS: status=%s exit=%d", rep.Status, rep.ExitCode)
		}
	})
}
