package db

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nilgate/nilgate/internal/config"
	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/testutil/benchharness"
)

const dogfoodConfigRelPath = "../../../deploy/dogfood/nilgate.dogfood.yaml"

func TestDogfoodConfig_StrictSchemaAndBR017(t *testing.T) {
	t.Run("nạp chặt deploy/dogfood/nilgate.dogfood.yaml qua config.Parse và kiểm bất biến BR-017 + PolicyDigest", func(t *testing.T) {
		raw := readRegularDogfoodConfig(t)
		lower := strings.ToLower(string(raw))
		for _, forbidden := range []string{"retainly", "angia", "angen", "famizi", "toni"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("vi phạm BR-017: tệp cấu hình dogfood công khai chứa từ khóa nội bộ %q", forbidden)
			}
		}

		cfg, err := config.Parse(raw)
		if err != nil {
			t.Fatalf("config.Parse(KnownFields) từ chối deploy/dogfood/nilgate.dogfood.yaml: %v", err)
		}
		assertDogfoodPolicyFields(t, cfg)

		enDigest := loadDogfoodPolicyDigest(t, string(raw))
		viRaw := strings.Replace(string(raw), "lang: en", "lang: vi", 1)
		viDigest := loadDogfoodPolicyDigest(t, viRaw)
		if !strings.HasPrefix(enDigest, "sha256:") || enDigest != viDigest {
			t.Fatalf("PolicyDigest phải chuẩn sha256 và bất biến giữa en (%s) và vi (%s)", enDigest, viDigest)
		}
	})
}

func TestDogfoodConfig_AllEightScenariosUnder3Seconds(t *testing.T) {
	if _, err := findRepoSquawkBinary(t); err != nil {
		t.Skip("chưa cài binary Squawk v2.75.0 cục bộ trong .bin/subtools")
	}
	raw := readRegularDogfoodConfig(t)
	localYAML := strings.ReplaceAll(string(raw), "baseRef: origin/main", "baseRef: main")

	suitePath := filepath.Join("..", "..", "..", "testdata", "benchmark", "synthetic_dogfood_scenarios.json")
	suite, err := benchharness.LoadDogfoodScenarios(suitePath)
	if err != nil {
		t.Fatalf("nạp synthetic_dogfood_scenarios.json thất bại: %v", err)
	}
	if len(suite.Scenarios) != 8 {
		t.Fatalf("kỳ vọng đủ 8 kịch bản dogfood, nhận %d", len(suite.Scenarios))
	}

	var totalDur time.Duration
	for _, sc := range suite.Scenarios {
		dur := verifySingleDogfoodScenario(t, sc, localYAML)
		totalDur += dur
	}
	avg := totalDur / time.Duration(len(suite.Scenarios))
	limit := dogfoodTimeBudget()
	t.Logf("DOGFOOD-SUMMARY: scenarios=%d avg=%s total=%s (nguong < %v)",
		len(suite.Scenarios), avg.Round(time.Millisecond), totalDur.Round(time.Millisecond), limit)
	if avg >= limit {
		t.Fatalf("thời gian trung bình dogfood %s vượt ngưỡng %v", avg, limit)
	}
}

func verifySingleDogfoodScenario(t *testing.T, sc benchharness.DogfoodScenario, dogfoodYAML string) time.Duration {
	t.Helper()
	repoDir := buildFullDogfoodScenarioRepo(t, sc, dogfoodYAML)
	start := time.Now()
	enRep := runDogfoodEngineWithLang(t, repoDir, "en")
	dur := time.Since(start)
	viRep := runDogfoodEngineWithLang(t, repoDir, "vi")

	assertBilingualDeterminism(t, enRep, viRep)
	if enRep.ExitCode != sc.ExpectedExitCode {
		t.Fatalf("%s: mã thoát thực tế %d != kỳ vọng %d (status=%s reason=%q)",
			sc.ID, enRep.ExitCode, sc.ExpectedExitCode, enRep.Status, enRep.IncompleteReason)
	}
	if !enRep.Redaction.CanaryPassed || !viRep.Redaction.CanaryPassed {
		t.Fatalf("%s: CanaryPassed phải true trên cả en/vi", sc.ID)
	}
	if sc.ExpectedOutcome == "PASS" && len(enRep.Findings) != 0 {
		t.Fatalf("%s (kịch bản sạch): kỳ vọng 0 cảnh báo giả, nhận %d: %+v", sc.ID, len(enRep.Findings), enRep.Findings)
	}
	for _, want := range sc.ExpectedRules {
		if !hasFindingRule(enRep.Findings, want.RuleID) {
			t.Fatalf("%s: thiếu quy tắc kỳ vọng %s (findings=%+v)", sc.ID, want.RuleID, enRep.Findings)
		}
	}
	t.Logf("[DOGFOOD] %s (%s): exit=%d status=%s findings=%d dur=%s",
		sc.ID, sc.ORMProfile, enRep.ExitCode, enRep.Status, len(enRep.Findings), dur.Round(time.Millisecond))
	if limit := dogfoodTimeBudget(); dur >= limit {
		t.Fatalf("%s: thời gian chạy %s vượt ngưỡng %v", sc.ID, dur, limit)
	}
	return dur
}

func dogfoodTimeBudget() time.Duration {
	if os.Getenv("CI") != "" && runtime.GOOS == "windows" {
		return 10 * time.Second
	}
	return 3 * time.Second
}

func readRegularDogfoodConfig(t *testing.T) []byte {
	t.Helper()
	info, err := os.Lstat(dogfoodConfigRelPath)
	if err != nil {
		t.Fatalf("không tìm thấy %s: %v", dogfoodConfigRelPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		t.Fatalf("%s bắt buộc là tệp thường không symlink", dogfoodConfigRelPath)
	}
	raw, err := os.ReadFile(dogfoodConfigRelPath)
	if err != nil {
		t.Fatalf("đọc %s thất bại: %v", dogfoodConfigRelPath, err)
	}
	return raw
}

func assertDogfoodPolicyFields(t *testing.T, cfg config.Config) {
	t.Helper()
	dbCfg := cfg.Groups.DB
	if cfg.Version != config.SchemaVersion || cfg.Lang != "en" || cfg.DefaultMode != config.ModeBlocking {
		t.Fatalf("tham số gốc sai: version=%q lang=%q defaultMode=%q", cfg.Version, cfg.Lang, cfg.DefaultMode)
	}
	if !cfg.DiffScope.Enabled || cfg.DiffScope.BaseRef != "origin/main" {
		t.Fatalf("diffScope sai: %+v", cfg.DiffScope)
	}
	if dbCfg.ORMProfile != "auto" || dbCfg.MigrationsDir != "drizzle" || dbCfg.OutOfBandDir != "drizzle/out-of-band" || !dbCfg.RunnerWrapsInTx {
		t.Fatalf("groups.db cơ bản sai: %+v", dbCfg)
	}
	if !dbCfg.Squawk.Enabled || dbCfg.RLS.Mode != "auto" || !slices.Equal(dbCfg.RLS.ExposedSchemas, []string{"public"}) {
		t.Fatalf("groups.db squawk/rls sai: squawk=%+v rls=%+v", dbCfg.Squawk, dbCfg.RLS)
	}
}

func loadDogfoodPolicyDigest(t *testing.T, yamlText string) string {
	t.Helper()
	repo := initDBTestRepo(t)
	writeDBFile(t, repo, "nilgate.yaml", yamlText)
	runDBGit(t, repo, "add", ".")
	runDBGit(t, repo, "commit", "-q", "-m", "commit dogfood policy")
	loaded, err := config.Load(repo, "nilgate.yaml", "main")
	if err != nil {
		t.Fatalf("config.Load thất bại: %v", err)
	}
	return loaded.PolicyDigest
}

func buildFullDogfoodScenarioRepo(t *testing.T, sc benchharness.DogfoodScenario, dogfoodYAML string) string {
	t.Helper()
	repo := initDBTestRepo(t)
	writeDBFile(t, repo, "nilgate.yaml", dogfoodYAML)
	if sc.ORMProfile == benchharness.ProfileDrizzleV1 {
		buildDogfoodV1GitLayout(t, repo, sc)
		return repo
	}
	tag := strings.TrimSuffix(path.Base(sc.MigrationFile), ".sql")
	if sc.ID == "dogfood-04" {
		writeDBDrizzleSteps(t, repo, []string{tag}, map[string]string{tag: sc.BaseSQL + "\n"})
		commitDogfoodStep(t, repo, "base")
		writeDBFile(t, repo, sc.MigrationFile, sc.HeadSQL+"\n")
		return repo
	}
	if strings.TrimSpace(sc.BaseSQL) != "" {
		writeDBDrizzleSteps(t, repo, []string{"0000_base"}, map[string]string{"0000_base": sc.BaseSQL + "\n"})
		commitDogfoodStep(t, repo, "base")
		writeDBDrizzleSteps(t, repo, []string{"0000_base", tag}, map[string]string{"0000_base": sc.BaseSQL + "\n", tag: sc.HeadSQL + "\n"})
		return repo
	}
	writeDBFile(t, repo, "README.md", "init\n")
	commitDogfoodStep(t, repo, "base")
	writeDBDrizzleSteps(t, repo, []string{tag}, map[string]string{tag: sc.HeadSQL + "\n"})
	return repo
}

func buildDogfoodV1GitLayout(t *testing.T, repo string, sc benchharness.DogfoodScenario) {
	t.Helper()
	const zeroID = "00000000-0000-0000-0000-000000000000"
	const baseID = "00000000-0000-4000-8000-000000000001"
	const headID = "00000000-0000-4000-8000-000000000002"
	baseDir := "20260409110000_base"
	headDir := path.Base(path.Dir(sc.MigrationFile))
	extra := ""
	if sc.ExpectedOutcome == "INCOMPLETE" {
		extra = `,"ddl":[]`
	}
	writeDBFile(t, repo, path.Join("drizzle", baseDir, "migration.sql"), sc.BaseSQL+"\n")
	writeDBFile(t, repo, path.Join("drizzle", baseDir, "snapshot.json"),
		fmt.Sprintf(`{"id":"%s","prevIds":["%s"],"version":"8","dialect":"postgres"%s}`, baseID, zeroID, extra))
	commitDogfoodStep(t, repo, "base")

	writeDBFile(t, repo, path.Join("drizzle", headDir, "migration.sql"), sc.HeadSQL+"\n")
	writeDBFile(t, repo, path.Join("drizzle", headDir, "snapshot.json"),
		fmt.Sprintf(`{"id":"%s","prevIds":["%s"],"version":"8","dialect":"postgres"%s}`, headID, baseID, extra))
}

func commitDogfoodStep(t *testing.T, repo, msg string) {
	t.Helper()
	runDBGit(t, repo, "add", ".")
	runDBGit(t, repo, "commit", "-q", "-m", msg)
}

func runDogfoodEngineWithLang(t *testing.T, repoDir, lang string) *report.EvidenceReport {
	t.Helper()
	eng := engine.New()
	eng.Register(New())
	rep, err := eng.Execute(context.Background(), engine.Options{
		WorkDir:         repoDir,
		ConfigPath:      "nilgate.yaml",
		TrustedBaseRef:  "main",
		DiffBaseRef:     "main",
		Lang:            lang,
		Groups:          []string{"db"},
		RegisteredRules: RegisteredRules(),
		CommentScanner:  CommentScanner(),
	})
	if err != nil {
		t.Fatalf("engine.Execute(%s) thất bại: %v", lang, err)
	}
	return rep
}
