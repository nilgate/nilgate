package benchharness_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	lockinfra "github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/infrastructure"
	"github.com/nilgate/nilgate/internal/testutil/benchharness"
)

func TestStage1Benchmark_Offline53Entries_TC058(t *testing.T) {
	if !hasLocalSquawkBinary(t) {
		t.Skip("chưa cài binary Squawk v2.75.0 cục bộ trong .bin/subtools")
	}
	entries, dogfood := loadAllBenchmarkManifests(t)
	results := make([]liveEntryResult, 0, len(entries)+len(dogfood.Scenarios))

	for _, sc := range dogfood.Scenarios {
		results = append(results, runDogfoodScenarioEntry(t, sc))
	}
	for _, entry := range entries {
		repo := buildOfflineCorpusRepo(t, entry)
		start := time.Now()
		rep := executeBenchEngine(t, repo, ".nilgate-bench.yaml", "", true)
		dur := time.Since(start)
		actual := normalizeActualRunForGT(entry.ID, entry.MigrationsDir, rep, entry.GroundTruth, false)
		ev := benchharness.EvaluateRun(entry.ID, entry.GroundTruth, actual)
		results = append(results, liveEntryResult{
			id: entry.ID, eval: ev, actual: actual, gt: entry.GroundTruth, duration: dur, incomplete: rep.IncompleteReason,
		})
	}

	metrics := logLiveBenchmarkSummary(t, results)
	if metrics.TotalEntries != 53 {
		t.Fatalf("kỳ vọng đủ 53 mục benchmark (8 dogfood + 45 corpus), nhận %d", metrics.TotalEntries)
	}
	if err := benchharness.MeetsNFR2(metrics); err != nil {
		t.Fatalf("bộ benchmark ngoại tuyến 53 mục chưa đạt NFR-2/TC-058: %v", err)
	}
}

func TestStage1Benchmark_Live45OSSRepos_TC058(t *testing.T) {
	if os.Getenv("DLATCH_RUN_OSS_BENCHMARK") != "1" {
		t.Skip("đặt DLATCH_RUN_OSS_BENCHMARK=1 để chạy benchmark trực tiếp trên 45 kho OSS GitHub + 8 dogfood")
	}
	if !hasLocalSquawkBinary(t) {
		t.Fatal("bắt buộc có binary Squawk v2.75.0 cục bộ khi chạy DLATCH_RUN_OSS_BENCHMARK=1")
	}
	cacheRoot := os.Getenv("DLATCH_OSS_CORPUS_DIR")
	if cacheRoot == "" {
		cacheRoot = "/tmp/nilgate-oss-corpus"
	}
	entries, dogfood := loadAllBenchmarkManifests(t)
	results := make([]liveEntryResult, 0, len(entries)+len(dogfood.Scenarios))

	for _, sc := range dogfood.Scenarios {
		results = append(results, runDogfoodScenarioEntry(t, sc))
	}
	for _, entry := range entries {
		results = append(results, runLiveOSSCorpusEntry(t, cacheRoot, entry))
	}

	metrics := logLiveBenchmarkSummary(t, results)
	if metrics.TotalEntries != 53 {
		t.Fatalf("kỳ vọng chạy đủ 53 mục thực tế (45 OSS + 8 dogfood), nhận %d", metrics.TotalEntries)
	}
	if metrics.IncompleteRate > benchharness.MaxNFR2IncompleteRate {
		t.Fatalf("tỷ lệ INCOMPLETE thực tế %.4f vượt trần NFR-2 %.4f", metrics.IncompleteRate, benchharness.MaxNFR2IncompleteRate)
	}
	if metrics.Recall < 0.95 {
		t.Fatalf("Recall thực tế %.4f thấp hơn ngưỡng kỳ vọng 0.95", metrics.Recall)
	}
}

func hasLocalSquawkBinary(t *testing.T) bool {
	t.Helper()
	name := ""
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "darwin/arm64":
		name = "squawk-darwin-arm64"
	case "darwin/amd64":
		name = "squawk-darwin-x64"
	case "linux/arm64":
		name = "squawk-linux-arm64"
	case "linux/amd64":
		name = "squawk-linux-x64"
	case "windows/amd64":
		name = "squawk-windows-x64.exe"
	}
	if name == "" {
		return false
	}
	p := filepath.Join("..", "..", "..", filepath.FromSlash(lockinfra.DefaultSquawkCacheRelDir), name)
	_, err := os.Stat(p)
	return err == nil
}
