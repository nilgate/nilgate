package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/report"
)

func TestEngineTC004PendingSuppressionAndPluginReset(t *testing.T) {
	t.Run("TC-004: miễn trừ mới trong PR bị khóa pending và xóa cờ Suppressed của plugin", func(t *testing.T) {
		baseYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-DB-SQK-L01:\n    mode: blocking\n"
		dir, _ := setupEngineGitRepo(t, baseYAML)

		prSQL := "-- squawk-ignore prefer-robust-stmts\n-- nilgate-ignore: NG-DB-SQK-L01 reason=\"fast fix\"\nALTER TABLE users ADD COLUMN score int;\n"
		if err := os.WriteFile(filepath.Join(dir, "0006_new.sql"), []byte(prSQL), 0o600); err != nil {
			t.Fatal(err)
		}

		eng := New()
		eng.Register(mockPlugin{
			name: "db",
			result: GroupResult{
				Group: "db",
				Findings: []report.Finding{
					{
						RuleID:            "NG-DB-SQK-L01",
						Severity:          report.SeverityWarning,
						Suppressed:        true, // plugin tự gắn cờ phải bị Lõi xóa sạch
						SuppressionReason: "plugin self-bypass",
						Location:          report.Location{File: "0006_new.sql", StartLine: 3},
						Message:           "Missing lock_timeout",
					},
				},
			},
		})

		rep, err := eng.Execute(context.Background(), Options{
			WorkDir:        dir,
			TrustedBaseRef: "main",
			DisableDiff:    true,
			Groups:         []string{"db"},
		})
		if err != nil {
			t.Fatalf("Execute thất bại: %v", err)
		}
		if rep.ExitCode != exitcode.Fail || rep.Status != report.StatusFail {
			t.Fatalf("miễn trừ pending trong PR không được hạ FAIL: status=%s exit=%d", rep.Status, rep.ExitCode)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].Suppressed {
			t.Fatalf("finding blocking phải giữ Suppressed=false, nhận: %+v", rep.Findings)
		}
	})
}

func TestEngineTC006HistoricalSuppressionRevokedOnModification(t *testing.T) {
	t.Run("TC-006: tệp lịch sử giữ nguyên byte miễn trừ hợp lệ còn sửa 1 dòng lập tức thu hồi", func(t *testing.T) {
		baseYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-DB-DRZ-002:\n    mode: blocking\n"
		dir, _ := setupEngineGitRepo(t, baseYAML)

		histSQL := "-- nilgate-ignore: NG-DB-DRZ-002 reason=\"legacy migration\"\nCREATE INDEX CONCURRENTLY idx_u ON users(email);\n"
		if err := os.WriteFile(filepath.Join(dir, "0005.sql"), []byte(histSQL), 0o600); err != nil {
			t.Fatal(err)
		}
		runEngineGit(t, dir, "add", "0005.sql")
		runEngineGit(t, dir, "commit", "-m", "thêm tệp lịch sử 0005.sql")

		eng := New()
		eng.Register(mockPlugin{
			name: "db",
			result: GroupResult{
				Group: "db",
				Findings: []report.Finding{
					{
						RuleID:   "NG-DB-DRZ-002",
						Severity: report.SeverityError,
						Location: report.Location{File: "0005.sql", StartLine: 2},
						Message:  "CONCURRENTLY inside tx",
					},
				},
			},
		})

		// Trường hợp A: tệp lịch sử giữ nguyên byte -> miễn trừ historical hợp lệ (PASS).
		repA, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", DisableDiff: true, Groups: []string{"db"}})
		if err != nil || repA.ExitCode != exitcode.Pass || !repA.Findings[0].Suppressed {
			t.Fatalf("trường hợp A phải PASS với Suppressed=true, nhận err=%v exit=%d findings=%+v", err, repA.ExitCode, repA.Findings)
		}

		// Trường hợp B: PR sửa 1 dòng trong 0005.sql -> thu hồi miễn trừ ngay lập tức (FAIL).
		if err := os.WriteFile(filepath.Join(dir, "0005.sql"), []byte(histSQL+"SELECT 1;\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		repB, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", DisableDiff: true, Groups: []string{"db"}})
		if err != nil || repB.ExitCode != exitcode.Fail || repB.Findings[0].Suppressed {
			t.Fatalf("trường hợp B sửa tệp lịch sử phải thu hồi miễn trừ và trả FAIL (1), nhận err=%v exit=%d findings=%+v", err, repB.ExitCode, repB.Findings)
		}
	})
}

func TestEngineEmitsNGCoreSup001DeduplicatedAndRespectsRegisteredRules(t *testing.T) {
	t.Run("Engine phát NG-CORE-SUP-001 đúng 1 lần mỗi tệp khi chỉ thị lỗi và chặn FAIL nếu blocking", func(t *testing.T) {
		baseYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-CORE-SUP-001:\n    mode: blocking\n"
		dir, _ := setupEngineGitRepo(t, baseYAML)

		badSQL := "-- nilgate-ignore: NG-DB-UNKNOWN-001 reason=\"bad\"\nSELECT 1;\nSELECT 2;\n"
		if err := os.WriteFile(filepath.Join(dir, "0007.sql"), []byte(badSQL), 0o600); err != nil {
			t.Fatal(err)
		}
		eng := New()
		eng.Register(mockPlugin{
			name: "db",
			result: GroupResult{
				Group: "db",
				Findings: []report.Finding{
					{RuleID: "NG-DB-DRZ-002", Severity: report.SeverityWarning, Location: report.Location{File: "0007.sql", StartLine: 2}, Message: "first"},
					{RuleID: "NG-DB-DRZ-003", Severity: report.SeverityWarning, Location: report.Location{File: "0007.sql", StartLine: 3}, Message: "second"},
				},
			},
		})

		rep, err := eng.Execute(context.Background(), Options{
			WorkDir:         dir,
			TrustedBaseRef:  "main",
			DisableDiff:     true,
			Groups:          []string{"db"},
			RegisteredRules: map[string]bool{"NG-DB-DRZ-002": true, "NG-DB-DRZ-003": true},
		})
		if err != nil {
			t.Fatalf("Execute thất bại: %v", err)
		}
		if rep.ExitCode != exitcode.Fail {
			t.Fatalf("NG-CORE-SUP-001 ở chế độ blocking phải trả FAIL (1), nhận %d", rep.ExitCode)
		}
		supErrCount := 0
		for _, f := range rep.Findings {
			if f.RuleID == "NG-CORE-SUP-001" {
				supErrCount++
			}
		}
		if supErrCount != 1 {
			t.Fatalf("kỳ vọng NG-CORE-SUP-001 phát đúng 1 lần dù tệp có 2 finding, nhận %d: %+v", supErrCount, rep.Findings)
		}
	})
}

func TestEngineSymlinkCannotForgeHistoricalAndZeroFindingScan(t *testing.T) {
	t.Run("symlink 0005.sql trong PR không thể giả mạo StateHistorical", func(t *testing.T) {
		baseYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-DB-DRZ-002:\n    mode: blocking\n"
		dir, _ := setupEngineGitRepo(t, baseYAML)

		histSQL := "-- nilgate-ignore: NG-DB-DRZ-002 reason=\"legacy\"\nCREATE INDEX CONCURRENTLY idx_u ON users(email);\n"
		if err := os.WriteFile(filepath.Join(dir, "0005.sql"), []byte(histSQL), 0o600); err != nil {
			t.Fatal(err)
		}
		runEngineGit(t, dir, "add", "0005.sql")
		runEngineGit(t, dir, "commit", "-m", "thêm 0005.sql lịch sử")

		if err := os.WriteFile(filepath.Join(dir, "backup.sql"), []byte(histSQL), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, "0005.sql")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("backup.sql", filepath.Join(dir, "0005.sql")); err != nil {
			t.Fatal(err)
		}

		eng := New()
		eng.Register(mockPlugin{
			name: "db",
			result: GroupResult{
				Group:    "db",
				Findings: []report.Finding{{RuleID: "NG-DB-DRZ-002", Severity: report.SeverityError, Location: report.Location{File: "0005.sql", StartLine: 2}, Message: "err"}},
			},
		})
		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", DisableDiff: true, Groups: []string{"db"}})
		if err != nil || rep.ExitCode != exitcode.Fail || rep.Findings[0].Suppressed {
			t.Fatalf("symlink không được phép nhận StateHistorical, nhận err=%v exit=%d findings=%+v", err, rep.ExitCode, rep.Findings)
		}
	})

	t.Run("tệp SQL có chỉ thị lỗi vẫn sinh NG-CORE-SUP-001 dù plugin trả 0 findings", func(t *testing.T) {
		baseYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-CORE-SUP-001:\n    mode: blocking\n"
		dir, _ := setupEngineGitRepo(t, baseYAML)
		if err := os.WriteFile(filepath.Join(dir, "clean_query.sql"), []byte("-- nilgate-ignore: * reason=\"all\"\nSELECT 1;\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		eng := New()
		eng.Register(mockPlugin{name: "db", result: GroupResult{Group: "db"}})
		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, TrustedBaseRef: "main", DisableDiff: true, Groups: []string{"db"}})
		if err != nil || rep.ExitCode != exitcode.Fail || len(rep.Findings) != 1 || rep.Findings[0].RuleID != "NG-CORE-SUP-001" {
			t.Fatalf("kỳ vọng phát hiện NG-CORE-SUP-001 dù plugin trả 0 findings, nhận err=%v exit=%d findings=%+v", err, rep.ExitCode, rep.Findings)
		}
	})
}

func TestEngineJSONOutputStripsOSCAndBiDi(t *testing.T) {
	t.Run("JSON đầu ra từ Engine cắt sạch OSC và BiDi trên Finding và IncompleteReason", func(t *testing.T) {
		dir := setupEngineMockDir(t)
		eng := New()
		eng.Register(mockPlugin{
			name: "db",
			result: GroupResult{
				Group:            "db",
				Incomplete:       true,
				IncompleteReason: "err \x1b]52;c;YWJj\u202e",
				Findings: []report.Finding{{
					RuleID:   "NG-MOCK-ADV",
					Severity: report.SeverityWarning,
					Location: report.Location{File: "0001_test.sql", StartLine: 1},
					Message:  "tbl \x1b]52;c;cGF5\u202e ok",
				}},
			},
		})
		rep, err := eng.Execute(context.Background(), Options{WorkDir: dir, DisableDiff: true, Groups: []string{"db"}})
		if err != nil {
			t.Fatalf("Execute thất bại: %v", err)
		}
		rawJSON, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("json.Marshal thất bại: %v", err)
		}
		if strings.Contains(string(rawJSON), "52;c;") || strings.Contains(string(rawJSON), "\u202e") {
			t.Fatalf("JSON đầu ra từ Engine còn sót OSC hoặc BiDi: %s", string(rawJSON))
		}
	})
}
