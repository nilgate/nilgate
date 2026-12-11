package engine

import (
	"context"
	"os"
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

func TestEngineAdvisoryFirstBlockingSuppressionAndRedaction(t *testing.T) {
	dir := t.TempDir()
	sqlFile := filepath.Join(dir, "0001_test.sql")
	if err := os.WriteFile(sqlFile, []byte("-- nilgate-ignore: NG-MOCK-SUP reason=\"verified safe\"\nSELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgYAML := `version: "0"
defaultMode: advisory
rules:
  NG-MOCK-BLK:
    mode: blocking
  NG-MOCK-SUP:
    mode: blocking
`
	if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	eng := New()
	eng.Register(mockPlugin{
		name: "mock",
		result: GroupResult{
			Group: "mock",
			Findings: []report.Finding{
				{
					RuleID:   "NG-MOCK-ADV",
					Severity: report.SeverityWarning,
					Location: report.Location{File: "0001_test.sql", StartLine: 1},
					Message:  "Advisory with leaked key sk-live-secret-1234567890",
				},
				{
					RuleID:   "NG-MOCK-SUP",
					Severity: report.SeverityError,
					Location: report.Location{File: "0001_test.sql", StartLine: 2},
					Message:  "Suppressed blocking finding",
				},
			},
		},
	})

	// 1. Advisory + suppressed blocking -> PASS (exit 0), secret redacted!
	rep, err := eng.Execute(context.Background(), Options{
		WorkDir:     dir,
		DisableDiff: true,
		Groups:      []string{"mock"},
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if rep.ExitCode != exitcode.Pass || rep.Status != report.StatusPass {
		t.Fatalf("expected PASS (0), got status=%s exit=%d", rep.Status, rep.ExitCode)
	}
	if !rep.Redaction.CanaryPassed {
		t.Fatalf("expected CanaryPassed=true")
	}
	if strings.Contains(rep.Findings[0].Message, "sk-live-secret-1234567890") {
		t.Fatalf("D8 violation: plugin finding message was not redacted: %q", rep.Findings[0].Message)
	}
	if !rep.Findings[1].Suppressed {
		t.Fatalf("expected NG-MOCK-SUP to be suppressed")
	}

	// 2. Active blocking finding + unregistered `db` group -> precedence 1 (FAIL) > 3 (INCOMPLETE)!
	eng.Register(mockPlugin{
		name: "mock-fail",
		result: GroupResult{
			Group: "mock-fail",
			Findings: []report.Finding{
				{
					RuleID:   "NG-MOCK-BLK",
					Severity: report.SeverityError,
					Location: report.Location{File: "0001_test.sql", StartLine: 2},
					Message:  "Active blocking finding",
				},
			},
		},
	})
	rep2, err := eng.Execute(context.Background(), Options{
		WorkDir:     dir,
		DisableDiff: true,
		Groups:      []string{"db", "mock-fail"},
	})
	if err != nil {
		t.Fatalf("Execute 2 failed: %v", err)
	}
	if rep2.ExitCode != exitcode.Fail || rep2.Status != report.StatusFail {
		t.Fatalf("expected FAIL (1) taking precedence over INCOMPLETE (3), got status=%s exit=%d", rep2.Status, rep2.ExitCode)
	}
}
