package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/gitdiff"
	"github.com/nilgate/nilgate/internal/redact"
	"github.com/nilgate/nilgate/internal/report"
)

type captureDiffPlugin struct {
	name            string
	capturedDetails []gitdiff.FileChange
	result          GroupResult
}

func (p *captureDiffPlugin) Name() string { return p.name }
func (p *captureDiffPlugin) Run(_ context.Context, req RunRequest) GroupResult {
	p.capturedDetails = append([]gitdiff.FileChange(nil), req.ChangedDetails...)
	return p.result
}

func setupPRDiffRepoForExtensions(t *testing.T) string {
	t.Helper()
	baseYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-DB-SQK-L01:\n    mode: blocking\n"
	dir, _ := setupEngineGitRepo(t, baseYAML)
	if err := os.WriteFile(filepath.Join(dir, "0001_old.sql"), []byte("SELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runEngineGit(t, dir, "add", "0001_old.sql")
	runEngineGit(t, dir, "commit", "-m", "thêm 0001_old.sql trên main")

	runEngineGit(t, dir, "checkout", "-b", "pr/changes")
	if err := os.Remove(filepath.Join(dir, "0001_old.sql")); err != nil {
		t.Fatal(err)
	}
	prSQL := "-- nilgate-ignore: NG-DB-SQK-L01 reason=\"fast fix postgresql://u:p@db.internal/app\"\nALTER TABLE users ADD COLUMN x int;\n"
	if err := os.WriteFile(filepath.Join(dir, "0002_new.sql"), []byte(prSQL), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestEngineWiresChangedDetailsCoverageGapsAndNewSuppressions(t *testing.T) {
	t.Run("Engine truyền ChangedDetails, che lọc CoverageGaps và xuất NewSuppressions cùng SuppressionState=pending", func(t *testing.T) {
		dir := setupPRDiffRepoForExtensions(t)
		plugin := &captureDiffPlugin{
			name: "db",
			result: GroupResult{
				Group: "db",
				Findings: []report.Finding{{
					RuleID:       "NG-DB-SQK-L01",
					Severity:     report.SeverityWarning,
					Location:     report.Location{File: "0002_new.sql", StartLine: 2},
					TargetObject: &report.TargetObject{Schema: "public", Table: "users", Operation: "ALTER_TABLE"},
					Message:      "Missing lock_timeout",
				}},
				CoverageGaps: []report.CoverageGap{{
					Category:  "outOfModel",
					RuleID:    "NG-DB-DRZ-003",
					Location:  report.Location{File: "0002_new.sql", StartLine: 2},
					Construct: "CREATE_TRIGGER",
					Detail:    "trigger for user@corp.vn CCCD 079099123456 \x1b]52;c;YWJj",
				}},
			},
		}

		eng := New()
		eng.Register(plugin)
		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", DiffBaseRef: "main", Groups: []string{"db"}})
		if err != nil || rep.ExitCode != exitcode.Fail {
			t.Fatalf("kỳ vọng FAIL (1) với miễn trừ pending, nhận err=%v exit=%d", err, rep.ExitCode)
		}
		if len(plugin.capturedDetails) < 2 {
			t.Fatalf("plugin phải nhận đầy đủ ChangedDetails gồm cả tệp bị xóa D, nhận: %+v", plugin.capturedDetails)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].Suppressed || rep.Findings[0].SuppressionState != "pending" {
			t.Fatalf("Finding phải có Suppressed=false và SuppressionState=pending, nhận: %+v", rep.Findings)
		}
		if len(rep.CoverageGaps) != 1 || strings.Contains(rep.CoverageGaps[0].Detail, "user@corp.vn") || strings.Contains(rep.CoverageGaps[0].Detail, "079099123456") || strings.Contains(rep.CoverageGaps[0].Detail, "52;c;") {
			t.Fatalf("CoverageGap chưa được che lọc sạch: %+v", rep.CoverageGaps)
		}
		if len(rep.NewSuppressions) != 1 || rep.NewSuppressions[0].State != "pending" || strings.Contains(rep.NewSuppressions[0].Reason, "db.internal") {
			t.Fatalf("NewSuppressions sai hoặc chưa được che lọc: %+v", rep.NewSuppressions)
		}
	})
}

func TestCanaryGateWipesCoverageGapsAndNewSuppressions(t *testing.T) {
	t.Run("CanaryGate thất bại xóa trắng đồng thời Findings, CoverageGaps, NewSuppressions và IncompleteReason", func(t *testing.T) {
		baseYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-DB-SQK-L01:\n    mode: blocking\n"
		dir, _ := setupEngineGitRepo(t, baseYAML)
		prSQL := "-- nilgate-ignore: NG-DB-SQK-L01 reason=\"pending note\"\nALTER TABLE t ADD COLUMN a int;\n"
		if err := os.WriteFile(filepath.Join(dir, "0002.sql"), []byte(prSQL), 0o600); err != nil {
			t.Fatal(err)
		}

		eng := New()
		eng.SetCanaryCheck(func(_ *redact.Redactor, _ *report.EvidenceReport) bool { return false })
		eng.Register(mockPlugin{
			name: "db",
			result: GroupResult{
				Group:            "db",
				Incomplete:       true,
				IncompleteReason: "some reason",
				Findings:         []report.Finding{{RuleID: "NG-DB-SQK-L01", Severity: report.SeverityError, Location: report.Location{File: "0002.sql", StartLine: 2}, Message: "msg"}},
				CoverageGaps:     []report.CoverageGap{{Category: "outOfModel", RuleID: "NG-DB-DRZ-003", Location: report.Location{File: "0002.sql", StartLine: 2}, Detail: "gap"}},
			},
		})

		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", DisableDiff: true, Groups: []string{"db"}})
		if !errors.Is(err, ErrRedactionCanaryFailed) {
			t.Fatalf("kỳ vọng ErrRedactionCanaryFailed, nhận: %v", err)
		}
		if len(rep.Findings) != 0 || len(rep.CoverageGaps) != 0 || len(rep.NewSuppressions) != 0 || rep.IncompleteReason != "" {
			t.Fatalf("CanaryGate phải xóa trắng cả 4 trường, nhận findings=%d gaps=%d sups=%d reason=%q",
				len(rep.Findings), len(rep.CoverageGaps), len(rep.NewSuppressions), rep.IncompleteReason)
		}
	})
}

func TestEngineRecordsNewSuppressionsWhenPluginReturnsZeroFindings(t *testing.T) {
	t.Run("tệp SQL mới trong PR có miễn trừ pending vẫn xuất hiện trong NewSuppressions dù plugin trả 0 findings", func(t *testing.T) {
		dir, _ := setupEngineGitRepo(t, "version: \"0\"\ndefaultMode: advisory\n")
		prSQL := "-- nilgate-ignore: NG-DB-SQK-L01 reason=\"chờ duyệt\"\nSELECT 1;\n"
		if err := os.WriteFile(filepath.Join(dir, "0003_clean.sql"), []byte(prSQL), 0o600); err != nil {
			t.Fatal(err)
		}

		eng := New()
		eng.Register(mockPlugin{name: "db", result: GroupResult{Group: "db"}})
		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", DisableDiff: true, Groups: []string{"db"}})
		if err != nil {
			t.Fatalf("Execute thất bại: %v", err)
		}
		if len(rep.NewSuppressions) != 1 || rep.NewSuppressions[0].RuleID != "NG-DB-SQK-L01" || rep.NewSuppressions[0].State != "pending" {
			t.Fatalf("phải ghi nhận NewSuppressions ngay cả khi plugin trả 0 findings, nhận: %+v", rep.NewSuppressions)
		}
	})
}
