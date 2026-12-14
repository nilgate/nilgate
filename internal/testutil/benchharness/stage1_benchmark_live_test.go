package benchharness_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/testutil/benchharness"
)

type liveEntryResult struct {
	id         string
	eval       benchharness.EntryEvaluation
	actual     benchharness.ActualRun
	gt         benchharness.GroundTruth
	duration   time.Duration
	incomplete string
	skipReason string
}

func cloneOrReuseOSSRepo(cacheRoot string, entry benchharness.CorpusEntry) (string, string) {
	dest := filepath.Join(cacheRoot, entry.ID)
	if info, err := os.Stat(filepath.Join(dest, ".git")); err == nil && info.IsDir() {
		if out, err := exec.Command("git", "-C", dest, "rev-parse", "HEAD").Output(); err == nil {
			if strings.TrimSpace(string(out)) == entry.CommitSHA {
				return dest, ""
			}
		}
	}
	_ = os.RemoveAll(dest)
	if err := os.MkdirAll(cacheRoot, 0o750); err != nil {
		return "", fmt.Sprintf("mkdir cache lỗi: %v", err)
	}
	cloneCmd := exec.Command("git", "clone", "--filter=blob:none", "--no-checkout", "--quiet", entry.RepoURL, dest)
	cloneCmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if out, err := cloneCmd.CombinedOutput(); err != nil {
		return "", fmt.Sprintf("clone thất bại: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	coCmd := exec.Command("git", "-C", dest, "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false", "checkout", "--force", "--quiet", entry.CommitSHA)
	coCmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if out, err := coCmd.CombinedOutput(); err != nil {
		return "", fmt.Sprintf("checkout %s thất bại: %v (%s)", entry.CommitSHA, err, strings.TrimSpace(string(out)))
	}
	return dest, ""
}

func runLiveOSSCorpusEntry(t *testing.T, cacheRoot string, entry benchharness.CorpusEntry) liveEntryResult {
	t.Helper()
	repoDir, skipReason := cloneOrReuseOSSRepo(cacheRoot, entry)
	if skipReason != "" {
		return liveEntryResult{id: entry.ID, skipReason: skipReason}
	}
	rlsMode := entry.RLSProfile
	if rlsMode == "" {
		rlsMode = "off"
	}
	cfgFile := ".nilgate-bench.yaml"
	cfg := fmt.Sprintf("version: \"0\"\ndefaultMode: blocking\ngroups:\n  db:\n    ormProfile: %s\n    migrationsDir: %s\n    rls:\n      mode: %s\n",
		entry.ORMProfile, entry.MigrationsDir, rlsMode)
	writeBenchFile(t, repoDir, cfgFile, cfg)
	defer func() { _ = os.Remove(filepath.Join(repoDir, cfgFile)) }()

	start := time.Now()
	rep := executeBenchEngine(t, repoDir, cfgFile, "", true)
	dur := time.Since(start)

	actual := normalizeActualRunForGT(entry.ID, entry.MigrationsDir, rep, entry.GroundTruth, true)
	ev := benchharness.EvaluateRun(entry.ID, entry.GroundTruth, actual)
	return liveEntryResult{
		id:         entry.ID,
		eval:       ev,
		actual:     actual,
		gt:         entry.GroundTruth,
		duration:   dur,
		incomplete: rep.IncompleteReason,
	}
}

func runDogfoodScenarioEntry(t *testing.T, sc benchharness.DogfoodScenario) liveEntryResult {
	t.Helper()
	repo := buildDogfoodStage1Repo(t, sc)
	start := time.Now()
	rep := executeBenchEngine(t, repo, "nilgate.yaml", "main", false)
	dur := time.Since(start)

	gt := benchharness.GroundTruth{
		ExpectedOutcome: sc.ExpectedOutcome,
		ExpectedRules:   sc.ExpectedRules,
		Notes:           sc.Notes,
	}
	actual := normalizeActualRunForGT(sc.ID, "drizzle", rep, gt, false)
	ev := benchharness.EvaluateRun(sc.ID, gt, actual)
	return liveEntryResult{
		id:         sc.ID,
		eval:       ev,
		actual:     actual,
		gt:         gt,
		duration:   dur,
		incomplete: rep.IncompleteReason,
	}
}

func logLiveBenchmarkSummary(t *testing.T, results []liveEntryResult) benchharness.BenchmarkMetrics {
	t.Helper()
	var evals []benchharness.EntryEvaluation
	var durs []time.Duration
	skipped := 0
	for _, r := range results {
		if r.skipReason != "" {
			skipped++
			t.Logf("[SKIP] %s: %s", r.id, r.skipReason)
			continue
		}
		evals = append(evals, r.eval)
		durs = append(durs, r.duration)
		if !r.eval.OutcomeMatch || r.eval.FP > 0 || r.eval.FN > 0 || r.eval.Incomplete {
			t.Logf("[DETAIL] %s: out=%s (want=%s) TP=%d FP=%d FN=%d dur=%s incomplete=%q actual=%+v",
				r.id, r.actual.Outcome, r.gt.ExpectedOutcome, r.eval.TP, r.eval.FP, r.eval.FN, r.duration.Round(time.Millisecond), r.incomplete, r.actual.Findings)
		}
	}
	m := benchharness.ComputeMetrics(evals)
	slices.Sort(durs)
	var med, p95 time.Duration
	if len(durs) > 0 {
		med = durs[len(durs)/2]
		p95Idx := min(len(durs)-1, (95*len(durs))/100)
		p95 = durs[p95Idx]
	}
	t.Logf("SUMMARY: total=%d skipped=%d outcomeMatch=%d/%d TP=%d FP=%d FN=%d Precision=%.4f Recall=%.4f FDR=%.4f Incomplete=%d (%.4f) median=%s p95=%s",
		m.TotalEntries, skipped, m.OutcomeMatches, m.TotalEntries, m.TP, m.FP, m.FN, m.Precision, m.Recall, m.FDR, m.IncompleteEntries, m.IncompleteRate, med.Round(time.Millisecond), p95.Round(time.Millisecond))
	logPerRuleBreakdown(t, results)
	return m
}

type ruleStat struct {
	matched    int
	unannFail  int
	passRepoFP int
	fn         int
}

func logPerRuleBreakdown(t *testing.T, results []liveEntryResult) {
	t.Helper()
	stats := make(map[string]*ruleStat)
	get := func(id string) *ruleStat {
		if stats[id] == nil {
			stats[id] = &ruleStat{}
		}
		return stats[id]
	}
	for _, r := range results {
		if r.skipReason != "" {
			continue
		}
		tallyEntryPerRule(r, get)
	}
	rules := make([]string, 0, len(stats))
	for k := range stats {
		rules = append(rules, k)
	}
	slices.Sort(rules)
	for _, rid := range rules {
		s := stats[rid]
		t.Logf("[RULE] %-15s TP=%3d unannotated_on_fail=%3d pass_repo_fp=%2d FN=%2d", rid, s.matched, s.unannFail, s.passRepoFP, s.fn)
	}
}

func tallyEntryPerRule(r liveEntryResult, get func(string) *ruleStat) {
	expected := make(map[string]int)
	for _, er := range r.gt.ExpectedRules {
		expected[er.RuleID+"|"+er.File]++
	}
	seen := make(map[string]int)
	for _, f := range r.actual.Findings {
		key := f.RuleID + "|" + f.File
		seen[key]++
		if expected[key] > 0 {
			get(f.RuleID).matched++
		} else if r.gt.ExpectedOutcome == "PASS" {
			get(f.RuleID).passRepoFP++
		} else {
			get(f.RuleID).unannFail++
		}
	}
	for _, er := range r.gt.ExpectedRules {
		minC := er.MinCount
		if minC <= 0 {
			minC = 1
		}
		if seen[er.RuleID+"|"+er.File] < minC {
			get(er.RuleID).fn++
		}
	}
}

func loadAllBenchmarkManifests(t *testing.T) ([]benchharness.CorpusEntry, benchharness.DogfoodSuite) {
	t.Helper()
	root := filepath.Join("..", "..", "..", "testdata", "benchmark")
	entries, err := benchharness.LoadMultipleManifests(
		filepath.Join(root, "corpus_manifest_part1.json"),
		filepath.Join(root, "corpus_manifest_part2.json"),
	)
	if err != nil {
		t.Fatalf("nạp corpus_manifest_part1+2 thất bại: %v", err)
	}
	dogfood, err := benchharness.LoadDogfoodScenarios(filepath.Join(root, "synthetic_dogfood_scenarios.json"))
	if err != nil {
		t.Fatalf("nạp synthetic_dogfood_scenarios thất bại: %v", err)
	}
	return entries, dogfood
}

var _ = report.StatusPass
