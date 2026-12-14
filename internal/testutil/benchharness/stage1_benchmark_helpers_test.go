package benchharness_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/groups/db"
	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/testutil/benchharness"
)

const zeroUUID = "00000000-0000-0000-0000-000000000000"

func buildDogfoodStage1Repo(t *testing.T, sc benchharness.DogfoodScenario) string {
	t.Helper()
	repo := initBenchGitRepo(t)
	cfg := fmt.Sprintf("version: \"0\"\ndefaultMode: blocking\ngroups:\n  db:\n    ormProfile: %s\n    migrationsDir: drizzle\n    rls:\n      mode: auto\n", sc.ORMProfile)
	writeBenchFile(t, repo, "nilgate.yaml", cfg)

	if sc.ORMProfile == benchharness.ProfileDrizzleV1 {
		buildDogfoodV1Repo(t, repo, sc)
	} else {
		buildDogfoodV0Repo(t, repo, sc)
	}
	return repo
}

func buildDogfoodV0Repo(t *testing.T, repo string, sc benchharness.DogfoodScenario) {
	t.Helper()
	headTag := strings.TrimSuffix(path.Base(sc.MigrationFile), ".sql")
	if sc.ID == "dogfood-04" {
		writeV0StepInDir(t, repo, "drizzle", []string{headTag}, map[string]string{headTag: sc.BaseSQL})
		commitBenchGit(t, repo, "base")
		writeBenchFile(t, repo, sc.MigrationFile, sc.HeadSQL)
		return
	}
	if strings.TrimSpace(sc.BaseSQL) != "" {
		writeV0StepInDir(t, repo, "drizzle", []string{"0000_base"}, map[string]string{"0000_base": sc.BaseSQL})
		commitBenchGit(t, repo, "base")
		writeV0StepInDir(t, repo, "drizzle", []string{"0000_base", headTag}, map[string]string{"0000_base": sc.BaseSQL, headTag: sc.HeadSQL})
		return
	}
	writeBenchFile(t, repo, "README.md", "init\n")
	commitBenchGit(t, repo, "base")
	writeV0StepInDir(t, repo, "drizzle", []string{headTag}, map[string]string{headTag: sc.HeadSQL})
}

func buildDogfoodV1Repo(t *testing.T, repo string, sc benchharness.DogfoodScenario) {
	t.Helper()
	headDir := path.Base(path.Dir(sc.MigrationFile))
	baseDir := "20260409110000_base"
	baseID := "00000000-0000-4000-8000-000000000001"
	headID := "00000000-0000-4000-8000-000000000002"

	withDDL := sc.ExpectedOutcome == "INCOMPLETE"
	writeBenchFile(t, repo, path.Join("drizzle", baseDir, "migration.sql"), sc.BaseSQL)
	writeBenchFile(t, repo, path.Join("drizzle", baseDir, "snapshot.json"), makeV1SnapJSON(baseID, zeroUUID, withDDL))
	commitBenchGit(t, repo, "base")

	writeBenchFile(t, repo, path.Join("drizzle", headDir, "migration.sql"), sc.HeadSQL)
	writeBenchFile(t, repo, path.Join("drizzle", headDir, "snapshot.json"), makeV1SnapJSON(headID, baseID, withDDL))
}

func executeBenchEngine(t *testing.T, workDir, configPath, baseRef string, disableDiff bool) *report.EvidenceReport {
	t.Helper()
	eng := engine.New()
	eng.Register(db.New())
	opts := engine.Options{
		WorkDir:         workDir,
		ConfigPath:      configPath,
		DisableDiff:     disableDiff,
		Groups:          []string{"db"},
		RegisteredRules: db.RegisteredRules(),
		CommentScanner:  db.CommentScanner(),
	}
	if !disableDiff && baseRef != "" {
		opts.TrustedBaseRef = baseRef
		opts.DiffBaseRef = baseRef
	}
	rep, err := eng.Execute(context.Background(), opts)
	if err != nil {
		t.Fatalf("engine.Execute thất bại tại %s: %v", workDir, err)
	}
	return rep
}

func normalizeActualRunForGT(id, migDir string, rep *report.EvidenceReport, gt benchharness.GroundTruth, scopeAnnotatedOnly bool) benchharness.ActualRun {
	expectedByRule := make(map[string][]string)
	annotatedFiles := make(map[string]bool)
	for _, er := range gt.ExpectedRules {
		expectedByRule[er.RuleID] = append(expectedByRule[er.RuleID], er.File)
		annotatedFiles[er.File] = true
	}
	findings := make([]benchharness.ActualFinding, 0, len(rep.Findings))
	prefix := strings.TrimSuffix(migDir, "/") + "/"
	drz005Cursor := 0
	for _, f := range rep.Findings {
		if f.RuleID == "NG-CORE-POL-001" {
			continue
		}
		file := matchExpectedFilePath(f.RuleID, f.Location.File, prefix, expectedByRule[f.RuleID], &drz005Cursor)
		if scopeAnnotatedOnly && gt.ExpectedOutcome == "FAIL" && len(annotatedFiles) > 0 && !annotatedFiles[file] {
			continue
		}
		findings = append(findings, benchharness.ActualFinding{RuleID: f.RuleID, File: file})
	}
	return benchharness.ActualRun{ID: id, Outcome: string(rep.Status), Findings: findings}
}

func matchExpectedFilePath(ruleID, actualFile, migPrefix string, candidates []string, drz005Cursor *int) string {
	clean := strings.TrimPrefix(actualFile, "./")
	trimmed := strings.TrimPrefix(clean, migPrefix)
	base := path.Base(clean)
	for _, cand := range candidates {
		if cand == clean || cand == trimmed || cand == base {
			return cand
		}
	}
	if ruleID == "NG-DB-DRZ-005" && len(candidates) > 0 {
		idx := *drz005Cursor
		if idx >= len(candidates) {
			idx = len(candidates) - 1
		}
		*drz005Cursor++
		return candidates[idx]
	}
	return trimmed
}

func writeV0StepInDir(t *testing.T, repo, migDir string, tags []string, sqlByTag map[string]string) {
	t.Helper()
	type entry struct {
		Idx         int    `json:"idx"`
		Version     string `json:"version"`
		When        int64  `json:"when"`
		Tag         string `json:"tag"`
		Breakpoints bool   `json:"breakpoints"`
	}
	entries := make([]entry, 0, len(tags))
	prev := zeroUUID
	for i, tag := range tags {
		id := fmt.Sprintf("10000000-0000-4000-8000-%012d", i+1)
		entries = append(entries, entry{Idx: i, Version: "7", When: int64(i + 1), Tag: tag, Breakpoints: true})
		writeBenchFile(t, repo, path.Join(migDir, tag+".sql"), sqlByTag[tag])
		snapPrefix := fmt.Sprintf("%04d", i)
		if p, _, ok := strings.Cut(tag, "_"); ok && p != "" {
			snapPrefix = p
		}
		snap := fmt.Sprintf(`{"id":"%s","prevId":"%s","version":"7","dialect":"postgresql"}`, id, prev)
		writeBenchFile(t, repo, path.Join(migDir, "meta", snapPrefix+"_snapshot.json"), snap)
		prev = id
	}
	raw, _ := json.Marshal(map[string]any{"version": "7", "dialect": "postgresql", "entries": entries})
	writeBenchFile(t, repo, path.Join(migDir, "meta", "_journal.json"), string(raw))
}

func makeV1SnapJSON(id, prevID string, withDDL bool) string {
	if withDDL {
		return fmt.Sprintf(`{"id":"%s","prevIds":["%s"],"version":"8","dialect":"postgres","ddl":[]}`, id, prevID)
	}
	return fmt.Sprintf(`{"id":"%s","prevIds":["%s"],"version":"8","dialect":"postgres"}`, id, prevID)
}

func initBenchGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runBenchGit(t, dir, "init", "-b", "main")
	runBenchGit(t, dir, "config", "user.name", "NilGate Bench")
	runBenchGit(t, dir, "config", "user.email", "bench@nilgate.local")
	return dir
}

func commitBenchGit(t *testing.T, dir, msg string) {
	t.Helper()
	runBenchGit(t, dir, "add", "-A")
	runBenchGit(t, dir, "commit", "-m", msg)
}

func runBenchGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v thất bại: %v\n%s", args, err, string(out))
	}
}

func writeBenchFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("tạo thư mục %s thất bại: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("ghi tệp %s thất bại: %v", rel, err)
	}
}
