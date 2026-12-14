package db

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/presentation"
	"github.com/nilgate/nilgate/internal/pgparse"
	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/testutil/benchharness"
	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

const (
	tc057MaxMedianDuration = 3 * time.Second
	tc057MaxP95Duration    = 5 * time.Second
	tc057MaxMemoryMiB      = 512.0
)

func TestWalkingSkeleton_GroupA_ObservableExitAndPIIZeroLeak(t *testing.T) {
	t.Parallel()
	bundle := synthetic.NewGenerator(20260410).BuildTrapBundle()

	t.Run("Nhóm A1: Observable Exit đầy đủ (tamper policy + split-head + sửa lịch sử + pending ignore + 4 kênh song ngữ)", func(t *testing.T) {
		repoDir := buildObservableExitRepo(t, bundle)
		eng := engine.New()
		eng.Register(New())
		runLang := func(lang string) *report.EvidenceReport {
			rep, err := eng.Execute(context.Background(), engine.Options{
				WorkDir: repoDir, TrustedBaseRef: "main", DiffBaseRef: "main", Lang: lang,
				Groups: []string{"db"}, RegisteredRules: RegisteredRules(), CommentScanner: CommentScanner(),
			})
			if err != nil {
				t.Fatalf("(%s) Engine.Execute thất bại: %v", lang, err)
			}
			return rep
		}
		enRep, viRep := runLang("en"), runLang("vi")
		if enRep.ExitCode != exitcode.Fail || !enRep.Redaction.CanaryPassed {
			t.Fatalf("kỳ vọng FAIL mã 1 và CanaryPassed=true, nhận exit=%d canary=%v", enRep.ExitCode, enRep.Redaction.CanaryPassed)
		}
		for _, ruleID := range []string{"NG-CORE-POL-001", presentation.RuleIDGraphIntegrity, presentation.RuleIDHistoryImmutable} {
			if !hasFindingRule(enRep.Findings, ruleID) {
				t.Fatalf("thiếu quy tắc bắt buộc %s: %+v", ruleID, enRep.Findings)
			}
		}
		hasPending := false
		for _, s := range enRep.NewSuppressions {
			if s.RuleID == presentation.RuleIDHistoryImmutable && s.State == "pending" {
				hasPending = true
			}
		}
		if !hasPending {
			t.Fatalf("thiếu NewSuppressions pending cho NG-DB-DRZ-004: %+v", enRep.NewSuppressions)
		}
		assertBilingualDeterminism(t, enRep, viRep)
		assertAllFourFormatsZeroLeak(t, enRep, "en", bundle)
		assertAllFourFormatsZeroLeak(t, viRep, "vi", bundle)
	})

	t.Run("Nhóm A2: lỗi cú pháp SQL chứa BrokenSQLWithPII trả INCOMPLETE mã 3 với 0 byte rò rỉ trên cả 4 kênh", func(t *testing.T) {
		repoDir := initDBTestRepo(t)
		writeDBDrizzleSteps(t, repoDir, []string{"0000_broken"}, map[string]string{"0000_broken": bundle.BrokenSQLWithPII})
		eng := engine.New()
		eng.Register(New())
		rep, err := eng.Execute(context.Background(), engine.Options{
			WorkDir: repoDir, DisableDiff: true, Groups: []string{"db"},
			RegisteredRules: RegisteredRules(), CommentScanner: CommentScanner(),
		})
		if err != nil || rep.ExitCode != exitcode.Incomplete || !hasFindingRule(rep.Findings, pgparse.RuleIDParseError) {
			t.Fatalf("kỳ vọng INCOMPLETE mã 3 + NG-DB-PARSE-001, nhận err=%v exit=%d findings=%+v", err, rep.ExitCode, rep.Findings)
		}
		assertAllFourFormatsZeroLeak(t, rep, "en", bundle)
		assertAllFourFormatsZeroLeak(t, rep, "vi", bundle)
	})
}

func TestWalkingSkeleton_GroupB_DogfoodRealPlugin(t *testing.T) {
	t.Parallel()
	t.Run("Nhóm B: chạy dogfood-04 (NG-DB-DRZ-004 FAIL) và dogfood-07 (PASS) bằng plugin db.New() thật", func(t *testing.T) {
		suite, err := benchharness.LoadDogfoodScenarios(filepath.Join("..", "..", "..", "testdata", "benchmark", "synthetic_dogfood_scenarios.json"))
		if err != nil {
			t.Fatalf("nạp synthetic_dogfood_scenarios.json thất bại: %v", err)
		}
		wantScenarios := map[string]struct{ tp, fp, fn int }{
			"dogfood-04": {tp: 1, fp: 0, fn: 0},
			"dogfood-07": {tp: 0, fp: 0, fn: 0},
		}
		matched := 0
		for _, sc := range suite.Scenarios {
			want, ok := wantScenarios[sc.ID]
			if !ok {
				continue
			}
			matched++
			repoDir := buildDogfoodGitRepo(t, sc)
			eng := engine.New()
			eng.Register(New())
			rep, err := eng.Execute(context.Background(), engine.Options{
				WorkDir: repoDir, TrustedBaseRef: "main", DiffBaseRef: "main", Groups: []string{"db"},
				RegisteredRules: RegisteredRules(), CommentScanner: CommentScanner(),
			})
			if err != nil {
				t.Fatalf("%s Engine.Execute thất bại: %v", sc.ID, err)
			}
			if rep.ExitCode != sc.ExpectedExitCode {
				t.Fatalf("%s sai exitCode: nhận %d, kỳ vọng %d", sc.ID, rep.ExitCode, sc.ExpectedExitCode)
			}
			gt := benchharness.GroundTruth{ExpectedOutcome: sc.ExpectedOutcome, ExpectedRules: sc.ExpectedRules, Notes: sc.Notes}
			ev := benchharness.EvaluateRun(sc.ID, gt, toActualRun(sc.ID, rep))
			if !ev.OutcomeMatch || ev.TP != want.tp || ev.FP != want.fp || ev.FN != want.fn {
				t.Fatalf("%s sai đối khớp EvaluateRun: nhận %+v, kỳ vọng TP=%d FP=%d FN=%d", sc.ID, ev, want.tp, want.fp, want.fn)
			}
		}
		if matched != len(wantScenarios) {
			t.Fatalf("không tìm đủ kịch bản dogfood-04 & dogfood-07 (chỉ thấy %d)", matched)
		}
	})
}

func TestWalkingSkeleton_GroupC_TC057PerformanceAndMemory(t *testing.T) {
	repoDir := buildPerf200StepsRepo(t)

	t.Run("Nhóm C1: TC-057 in-process trên kho 200 migrations + 5 tệp PR DDL (median < 3s, p95 < 5s, Sys <= 512 MiB)", func(t *testing.T) {
		eng := engine.New()
		eng.Register(New())
		samples := make([]time.Duration, 0, 3)
		for range 3 {
			start := time.Now()
			rep, err := eng.Execute(context.Background(), engine.Options{
				WorkDir: repoDir, TrustedBaseRef: "main", DiffBaseRef: "main", Groups: []string{"db"},
				RegisteredRules: RegisteredRules(), CommentScanner: CommentScanner(),
			})
			if err != nil || rep.ExitCode != exitcode.Pass {
				t.Fatalf("TC-057 in-process thất bại: err=%v exit=%d", err, rep.ExitCode)
			}
			_ = report.RenderText(rep, "en")
			_ = report.RenderMarkdown(rep, "en", "db")
			_, _ = json.Marshal(rep)
			_, _ = report.RenderSARIF(rep)
			samples = append(samples, time.Since(start))
		}
		med, p95, maxDur := computeDurationStats(samples)
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		sysMiB := float64(ms.Sys) / (1024 * 1024)
		t.Logf("TC-057 in-process (3 luot, 200 migrations + 5 PR SQL): median=%v p95=%v max=%v MemStats.Sys=%.2f MiB", med, p95, maxDur, sysMiB)
		medLimit, p95Limit := tc057MaxMedianDuration, tc057MaxP95Duration
		if os.Getenv("CI") != "" && runtime.GOOS == "windows" {
			medLimit = 10 * time.Second
			p95Limit = 15 * time.Second
		}
		if med >= medLimit || p95 >= p95Limit || sysMiB > tc057MaxMemoryMiB {
			t.Fatalf("vượt ngưỡng TC-057/NFR-1: median=%v (limit=%v) p95=%v (limit=%v) sys=%.2f MiB", med, medLimit, p95, p95Limit, sysMiB)
		}
	})

	t.Run("Nhóm C2: TC-057 soak 30 lượt cold-start CLI binary thật (DLATCH_RUN_TC057_SOAK=1)", func(t *testing.T) {
		if os.Getenv("DLATCH_RUN_TC057_SOAK") != "1" {
			t.Skip("đặt DLATCH_RUN_TC057_SOAK=1 để chạy 30 lượt cold-start CLI subprocess")
		}
		runTC057ColdStartSoak30(t, repoDir)
	})
}

func runTC057ColdStartSoak30(t *testing.T, repoDir string) {
	t.Helper()
	binName := "nilgate"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("lấy gốc kho: %v", err)
	}
	buildCmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", binPath, "./cmd/nilgate")
	buildCmd.Dir = repoRoot
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("biên dịch binary nilgate thất bại: %v\n%s", err, string(out))
	}

	subtoolCache := os.Getenv("NILGATE_SUBTOOL_CACHE_DIR")
	if subtoolCache == "" {
		subtoolCache = filepath.Join(repoRoot, ".bin", "subtools", "squawk", "v2.75.0")
	}

	samples := make([]time.Duration, 0, 30)
	var peakRSSMiB float64
	for i := range 30 {
		start := time.Now()
		cmd := exec.Command(binPath, "db", "check", "--policy-base", "main", "--base", "main", "--format", "json")
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(), "NILGATE_SUBTOOL_CACHE_DIR="+subtoolCache)
		out, err := cmd.CombinedOutput()
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("lượt cold-start #%d thất bại: %v\n%s", i+1, err, string(out))
		}
		var rep report.EvidenceReport
		if err := json.Unmarshal(out, &rep); err != nil || rep.Status != report.StatusPass || !rep.Redaction.CanaryPassed {
			t.Fatalf("lượt cold-start #%d trả JSON không hợp lệ hoặc CanaryPassed=false: err=%v status=%s canary=%v",
				i+1, err, rep.Status, rep.Redaction.CanaryPassed)
		}
		samples = append(samples, elapsed)
		if rssMiB, ok := extractProcessMaxRSSMiB(cmd.ProcessState); ok && rssMiB > peakRSSMiB {
			peakRSSMiB = rssMiB
		}
	}
	med, p95, maxDur := computeDurationStats(samples)
	t.Logf("TC-057 cold-start CLI (30 luot, 200 migrations + 5 PR SQL): median=%v p95=%v max=%v PeakRSS=%.2f MiB", med, p95, maxDur, peakRSSMiB)
	if (runtime.GOOS == "darwin" || runtime.GOOS == "linux") && peakRSSMiB <= 0 {
		t.Fatalf("không đo được PeakRSS hợp lệ trên %s (peakRSSMiB=%.2f)", runtime.GOOS, peakRSSMiB)
	}
	if med >= tc057MaxMedianDuration || p95 >= tc057MaxP95Duration || peakRSSMiB > tc057MaxMemoryMiB {
		t.Fatalf("vượt ngưỡng TC-057 cold-start: median=%v p95=%v PeakRSS=%.2f MiB", med, p95, peakRSSMiB)
	}
}
