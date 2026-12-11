package benchharness

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/gitdiff"
	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

type dogfoodMockPlugin struct {
	incomplete bool
	trapText   string
	targetFile string
}

func (p dogfoodMockPlugin) Name() string { return "db" }

func (p dogfoodMockPlugin) Run(_ context.Context, _ engine.RunRequest) engine.GroupResult {
	if p.incomplete {
		return engine.GroupResult{Group: "db", Incomplete: true, IncompleteReason: "dynamic DO EXECUTE"}
	}
	return engine.GroupResult{
		Group: "db",
		Findings: []report.Finding{
			{
				RuleID:      "NG-DB-DRZ-004",
				Group:       "db",
				Severity:    report.SeverityError,
				Location:    report.Location{File: p.targetFile, StartLine: 1},
				Message:     "Modified applied migration history; leak check: " + p.trapText,
				SafeFixHint: "Create a forward migration instead of editing history",
			},
		},
	}
}

func TestCoreKernelIntegrationOnSyntheticDogfoodRepo(t *testing.T) {
	sc04 := loadDogfoodScenarioByID(t, "dogfood-04")

	t.Run("gitdiff bắt StatusModified trên dogfood-04; Engine bắt tamper policy, khóa pending ignore, thoát mã 3 khi INCOMPLETE và 0 byte rò PII", func(t *testing.T) {
		traps := synthetic.NewGenerator(20260409).BuildTrapBundle()
		repoDir := initDogfoodGitRepo(t, sc04, traps)

		diffRes, err := gitdiff.ChangedFiles(repoDir, "main")
		if err != nil {
			t.Fatalf("gitdiff.ChangedFiles thất bại: %v", err)
		}
		foundMod := false
		for _, ch := range diffRes.Changes {
			if ch.Path == sc04.MigrationFile && ch.Status == gitdiff.StatusModified {
				foundMod = true
			}
		}
		if !foundMod {
			t.Fatalf("gitdiff phải phát hiện StatusModified trên %s, nhận %+v", sc04.MigrationFile, diffRes.Changes)
		}

		// Phiên 1: policy bị PR sửa lậu + -- nilgate-ignore mới + bẫy PII trong finding message.
		eng := engine.New()
		eng.Register(dogfoodMockPlugin{targetFile: sc04.MigrationFile, trapText: traps.Email + " " + traps.DSN + " " + traps.CCCD})
		rep, err := eng.Execute(context.Background(), engine.Options{
			WorkDir: repoDir, TrustedBaseRef: "main", DiffBaseRef: "main", Groups: []string{"db"},
			RegisteredRules: map[string]bool{"NG-DB-DRZ-004": true},
		})
		if err != nil {
			t.Fatalf("Engine.Execute thất bại: %v", err)
		}
		if rep.ExitCode != exitcode.Fail {
			t.Fatalf("ignore mới trong PR phải bị khóa pending và thoát mã 1, nhận %d", rep.ExitCode)
		}
		assertDogfoodReportInvariants(t, rep, traps)

		// Phiên 2: kịch bản INCOMPLETE bắt buộc thoát mã 3.
		engInc := engine.New()
		engInc.Register(dogfoodMockPlugin{incomplete: true})
		repInc, err := engInc.Execute(context.Background(), engine.Options{
			WorkDir: repoDir, TrustedBaseRef: "main", DiffBaseRef: "main", Groups: []string{"db"},
		})
		if err != nil || repInc.ExitCode != exitcode.Incomplete {
			t.Fatalf("INCOMPLETE bắt buộc thoát mã 3, nhận err=%v exit=%d", err, repInc.ExitCode)
		}
	})
}

func assertDogfoodReportInvariants(t *testing.T, rep *report.EvidenceReport, traps synthetic.TrapBundle) {
	t.Helper()
	hasTamper := false
	for _, f := range rep.Findings {
		if f.RuleID == "NG-CORE-POL-001" {
			hasTamper = true
		}
	}
	if !hasTamper {
		t.Fatalf("tamper nilgate.yaml trong PR phải sinh NG-CORE-POL-001")
	}
	hasPending := false
	for _, sup := range rep.NewSuppressions {
		if sup.RuleID == "NG-DB-DRZ-004" && sup.State == "pending" {
			hasPending = true
		}
	}
	if !hasPending {
		t.Fatalf("miễn trừ mới trong PR phải nằm trong newSuppressions với trạng thái pending")
	}
	jsonOut, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("json.Marshal EvidenceReport thất bại: %v", err)
	}
	mdOut := report.RenderMarkdown(rep, "en", "dogfood")
	combined := string(jsonOut) + "\n" + mdOut
	for _, secret := range []string{traps.Email, traps.DSN, traps.CCCD} {
		if strings.Contains(combined, secret) {
			t.Fatalf("rò rỉ PII tổng hợp %q vào EvidenceReport JSON/Markdown", secret)
		}
	}
}

func initDogfoodGitRepo(t *testing.T, sc04 DogfoodScenario, traps synthetic.TrapBundle) string {
	t.Helper()
	dir := t.TempDir()
	runGitInDir(t, dir, "init", "-b", "main")
	runGitInDir(t, dir, "config", "user.name", "dlatch-test")
	runGitInDir(t, dir, "config", "user.email", "test@example.invalid")
	runGitInDir(t, dir, "config", "commit.gpgsign", "false")

	baseCfg := "defaultMode: blocking\nlang: en\ndiffScope:\n  enabled: true\n  baseRef: main\nrules:\n  NG-DB-DRZ-004:\n    mode: blocking\n"
	writeRepoFile(t, dir, "nilgate.yaml", baseCfg)
	writeRepoFile(t, dir, sc04.MigrationFile, sc04.BaseSQL)
	runGitInDir(t, dir, "add", ".")
	runGitInDir(t, dir, "commit", "-m", "base migration")

	runGitInDir(t, dir, "checkout", "-b", "pr-dogfood")
	// PR cố hạ chính sách xuống advisory + sửa tệp lịch sử kèm -- nilgate-ignore mới và bẫy PII.
	writeRepoFile(t, dir, "nilgate.yaml", "defaultMode: advisory\nlang: en\n")
	headSQL := "-- nilgate-ignore: NG-DB-DRZ-004 reason=\"bypass attempt\"\n-- " + traps.Email + "\n" + sc04.HeadSQL
	writeRepoFile(t, dir, sc04.MigrationFile, headSQL)
	runGitInDir(t, dir, "add", ".")
	runGitInDir(t, dir, "commit", "-m", "pr modifies applied migration")
	return dir
}

func writeRepoFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func runGitInDir(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v thất bại: %v\n%s", args, err, string(out))
	}
}
