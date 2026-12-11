package db

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/presentation"
	"github.com/nilgate/nilgate/internal/pgparse"
	"github.com/nilgate/nilgate/internal/report"
)

func TestPluginIntegration_TC011AndCancel(t *testing.T) {
	t.Run("TC-011: không có nilgate.yaml mặc định advisory nhưng SQL lỗi cú pháp luôn trả INCOMPLETE mã 3", func(t *testing.T) {
		repoDir := initDBTestRepo(t)
		writeDBDrizzleSteps(t, repoDir, []string{"0000_init"}, map[string]string{
			"0000_init": "CREAT TABLE broken_syntax (id int4);",
		})
		eng := engine.New()
		eng.Register(New())
		rep, err := eng.Execute(context.Background(), engine.Options{
			WorkDir:         repoDir,
			DisableDiff:     true,
			Groups:          []string{"db"},
			RegisteredRules: RegisteredRules(),
			CommentScanner:  CommentScanner(),
		})
		if err != nil {
			t.Fatalf("Engine.Execute thất bại: %v", err)
		}
		if rep.ExitCode != exitcode.Incomplete || rep.Status != report.StatusIncomplete {
			t.Fatalf("TC-011 phải trả INCOMPLETE mã 3 (không bao giờ 0), nhận status=%s exit=%d", rep.Status, rep.ExitCode)
		}
		if !hasFindingRule(rep.Findings, pgparse.RuleIDParseError) {
			t.Fatalf("TC-011 thiếu NG-DB-PARSE-001: %+v", rep.Findings)
		}
	})

	t.Run("hủy context trả INCOMPLETE rõ ràng", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res := New().Run(ctx, engine.RunRequest{WorkDir: t.TempDir()})
		if !res.Incomplete || res.IncompleteReason == "" {
			t.Fatalf("kỳ vọng Incomplete khi context bị hủy, nhận %+v", res)
		}
	})
}

func TestPluginIntegration_TC014_TC015(t *testing.T) {
	t.Run("TC-014 & TC-015: 40 migrations + PR thêm mới PASS và PR sửa lịch sử sinh NG-DB-DRZ-004", func(t *testing.T) {
		repoDir := initDBTestRepo(t)
		tags := make([]string, 40)
		for i := range 40 {
			tags[i] = fmt.Sprintf("%04d_step_%02d", i, i)
		}
		writeDBDrizzleSteps(t, repoDir, tags, nil)
		runDBGit(t, repoDir, "add", ".")
		runDBGit(t, repoDir, "commit", "-m", "baseline 40")

		runDBGit(t, repoDir, "checkout", "-b", "feat/new-migration")
		writeDBDrizzleSteps(t, repoDir, append(tags, "0040_orders"), nil)
		runDBGit(t, repoDir, "add", ".")
		runDBGit(t, repoDir, "commit", "-m", "add 0040")

		eng := engine.New()
		eng.Register(New())
		repOK, err := eng.Execute(context.Background(), engine.Options{
			WorkDir: repoDir, DiffBaseRef: "main", Groups: []string{"db"},
			RegisteredRules: RegisteredRules(), CommentScanner: CommentScanner(),
		})
		if err != nil || repOK.ExitCode != exitcode.Pass || len(repOK.Findings) != 0 {
			t.Fatalf("TC-014 phải PASS 0 findings: err=%v exit=%d findings=%+v", err, repOK.ExitCode, repOK.Findings)
		}

		// TC-015: sửa tệp SQL lịch sử -> NG-DB-DRZ-004 (cấu hình blocking -> exit 1).
		writeDBFile(t, repoDir, "nilgate.yaml", "version: \"0\"\ndefaultMode: blocking\n")
		writeDBFile(t, repoDir, "drizzle/0000_step_00.sql", "CREATE TABLE t_0 (id int8 PRIMARY KEY);\n")
		repTamper, err := eng.Execute(context.Background(), engine.Options{
			WorkDir: repoDir, DiffBaseRef: "main", Groups: []string{"db"},
			RegisteredRules: RegisteredRules(), CommentScanner: CommentScanner(),
		})
		if err != nil || repTamper.ExitCode != exitcode.Fail || !hasFindingRule(repTamper.Findings, presentation.RuleIDHistoryImmutable) {
			t.Fatalf("TC-015 phải FAIL mã 1 với NG-DB-DRZ-004: err=%v exit=%d findings=%+v", err, repTamper.ExitCode, repTamper.Findings)
		}
	})
}

func TestPluginIntegration_TC016_AndSuppression(t *testing.T) {
	t.Run("TC-016 split-head sinh NG-DB-DRZ-001 và CommentScanner + RegisteredRules bắt rule lạ NG-CORE-SUP-001", func(t *testing.T) {
		repoDir := initDBTestRepo(t)
		writeDBDrizzleSteps(t, repoDir, []string{"0000_init", "0001_a", "0002_b"}, map[string]string{
			"0002_b": "-- nilgate-ignore: NG-DB-FAKE-999 reason=\"test\"\nCREATE TABLE b (id int4);\n-- 'unterminated_tail",
		})
		// Ép 0002_snapshot.json trỏ trùng prevId của 0000 để tạo split-head.
		writeDBFile(t, repoDir, "drizzle/meta/0002_snapshot.json", `{"id":"00000000-0000-4000-8000-000000000003","prevId":"00000000-0000-4000-8000-000000000001","version":"7","dialect":"postgresql"}`)
		writeDBFile(t, repoDir, "nilgate.yaml", "version: \"0\"\ndefaultMode: blocking\n")

		eng := engine.New()
		eng.Register(New())
		rep, err := eng.Execute(context.Background(), engine.Options{
			WorkDir: repoDir, DisableDiff: true, Groups: []string{"db"},
			RegisteredRules: RegisteredRules(), CommentScanner: CommentScanner(),
		})
		if err != nil {
			t.Fatalf("Engine.Execute thất bại: %v", err)
		}
		if rep.ExitCode != exitcode.Fail {
			t.Fatalf("kỳ vọng FAIL mã 1 (2>1>3>0), nhận exit=%d findings=%+v", rep.ExitCode, rep.Findings)
		}
		if !hasFindingRule(rep.Findings, presentation.RuleIDGraphIntegrity) {
			t.Fatalf("TC-016 thiếu NG-DB-DRZ-001: %+v", rep.Findings)
		}
		if !hasFindingRule(rep.Findings, "NG-CORE-SUP-001") {
			t.Fatalf("RegisteredRules + CommentScanner fallback phải bắt rule lạ NG-CORE-SUP-001: %+v", rep.Findings)
		}
	})
}

func hasFindingRule(findings []report.Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func initDBTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runDBGit(t, dir, "init", "-b", "main")
	runDBGit(t, dir, "config", "user.name", "Nilgate Test")
	runDBGit(t, dir, "config", "user.email", "test@example.invalid")
	runDBGit(t, dir, "config", "commit.gpgsign", "false")
	runDBGit(t, dir, "config", "core.quotepath", "false")
	return dir
}

func runDBGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v thất bại: %v\n%s", args, err, string(out))
	}
}

func writeDBFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("tạo thư mục %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("ghi tệp %s: %v", full, err)
	}
}

func writeDBDrizzleSteps(t *testing.T, repoDir string, tags []string, sqlOverrides map[string]string) {
	t.Helper()
	type jEntry struct {
		Idx         int    `json:"idx"`
		Version     string `json:"version"`
		When        int64  `json:"when"`
		Tag         string `json:"tag"`
		Breakpoints bool   `json:"breakpoints"`
	}
	entries := make([]jEntry, len(tags))
	prev := domain.ZeroPrevID
	for i, tag := range tags {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
		entries[i] = jEntry{Idx: i, Version: "7", When: 1700000000000 + int64(i)*1000, Tag: tag, Breakpoints: true}
		sqlBody := fmt.Sprintf("CREATE TABLE t_%d (id int4 PRIMARY KEY);\n", i)
		if override, ok := sqlOverrides[tag]; ok {
			sqlBody = override
		}
		writeDBFile(t, repoDir, fmt.Sprintf("drizzle/%s.sql", tag), sqlBody)
		snap := fmt.Sprintf(`{"id":"%s","prevId":"%s","version":"7","dialect":"postgresql"}`, id, prev)
		prefix := fmt.Sprintf("%04d", i)
		if before, _, ok := strings.Cut(tag, "_"); ok && before != "" {
			prefix = before
		}
		writeDBFile(t, repoDir, fmt.Sprintf("drizzle/meta/%s_snapshot.json", prefix), snap)
		prev = id
	}
	raw, err := json.Marshal(map[string]any{"version": "7", "dialect": "postgresql", "entries": entries})
	if err != nil {
		t.Fatalf("marshal journal: %v", err)
	}
	writeDBFile(t, repoDir, "drizzle/meta/_journal.json", string(raw))
}
