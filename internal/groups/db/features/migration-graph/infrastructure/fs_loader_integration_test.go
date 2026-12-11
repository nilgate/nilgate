package infrastructure

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/gitdiff"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

type testJournalFile struct {
	Version string             `json:"version"`
	Dialect string             `json:"dialect"`
	Entries []testJournalEntry `json:"entries"`
}

type testJournalEntry struct {
	Idx         int    `json:"idx"`
	Version     string `json:"version"`
	When        int64  `json:"when"`
	Tag         string `json:"tag"`
	Breakpoints bool   `json:"breakpoints"`
}

type testSnapshotFile struct {
	ID      string `json:"id"`
	PrevID  string `json:"prevId"`
	Version string `json:"version"`
	Dialect string `json:"dialect"`
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("lệnh git %v thất bại: %v\n%s", args, err, string(out))
	}
}

func initGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "init", "-b", "main")
	runGit(t, dir, "config", "user.name", "Nilgate Test")
	runGit(t, dir, "config", "user.email", "test@example.invalid")
	runGit(t, dir, "config", "commit.gpgsign", "false")
	runGit(t, dir, "config", "core.quotepath", "false")
	runGit(t, dir, "config", "core.symlinks", "true")
	return dir
}

func writeRepoFile(t *testing.T, repoDir, relPath, content string) {
	t.Helper()
	full := filepath.Join(repoDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("tạo thư mục %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("ghi tệp %s: %v", full, err)
	}
}

func writeDrizzleFixture(t *testing.T, repoDir string, tags []string) {
	t.Helper()
	entries := make([]testJournalEntry, len(tags))
	prev := domain.ZeroPrevID
	for i, tag := range tags {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
		entries[i] = testJournalEntry{
			Idx: i, Version: "7", When: 1700000000000 + int64(i)*1000, Tag: tag, Breakpoints: true,
		}
		writeRepoFile(t, repoDir, fmt.Sprintf("drizzle/%s.sql", tag), fmt.Sprintf("CREATE TABLE t_%d (id int4 PRIMARY KEY);\n", i))
		snapBytes, err := json.Marshal(testSnapshotFile{ID: id, PrevID: prev, Version: "7", Dialect: "postgresql"})
		if err != nil {
			t.Fatalf("marshal snapshot %d: %v", i, err)
		}
		prefix := fmt.Sprintf("%04d", i)
		if before, _, ok := strings.Cut(tag, "_"); ok && before != "" {
			prefix = before
		}
		writeRepoFile(t, repoDir, fmt.Sprintf("drizzle/meta/%s_snapshot.json", prefix), string(snapBytes))
		prev = id
	}
	jBytes, err := json.Marshal(testJournalFile{Version: "7", Dialect: "postgresql", Entries: entries})
	if err != nil {
		t.Fatalf("marshal journal: %v", err)
	}
	writeRepoFile(t, repoDir, "drizzle/meta/_journal.json", string(jBytes))
}

func toDomainChanges(diffRes *gitdiff.Result) ([]domain.HistoryFileChange, []string) {
	changes := make([]domain.HistoryFileChange, 0, len(diffRes.Changes))
	for _, ch := range diffRes.Changes {
		changes = append(changes, domain.HistoryFileChange{
			Op:      domain.HistoryChangeOp(ch.Status),
			Path:    ch.Path,
			OldPath: ch.OldPath,
		})
	}
	files := make([]string, 0, len(diffRes.Files))
	for f := range diffRes.Files {
		files = append(files, f)
	}
	slices.Sort(files)
	return changes, files
}

func TestIntegration_TC014_RealGit40MigrationsAndNewPR(t *testing.T) {
	t.Run("TC-014: kho Git thật 40 migrations + out-of-band + PR thêm 0040_orders.sql chỉ quét đúng 1 tệp mới", func(t *testing.T) {
		repoDir := initGitRepo(t)
		tags := make([]string, 40)
		for i := range 40 {
			tags[i] = fmt.Sprintf("%04d_step_%02d", i, i)
		}
		writeDrizzleFixture(t, repoDir, tags)
		writeRepoFile(t, repoDir, "drizzle/out-of-band/0001_concurrent_idx.sql", "CREATE INDEX CONCURRENTLY idx_a ON t_0 (id);\n")
		runGit(t, repoDir, "add", ".")
		runGit(t, repoDir, "commit", "-m", "baseline 40 migrations")

		runGit(t, repoDir, "checkout", "-b", "feat/pr-0040")
		writeDrizzleFixture(t, repoDir, append(tags, "0040_orders"))
		runGit(t, repoDir, "add", ".")
		runGit(t, repoDir, "commit", "-m", "add 0040_orders")

		diffRes, err := gitdiff.ChangedFiles(repoDir, "main")
		if err != nil {
			t.Fatalf("gitdiff.ChangedFiles thất bại: %v", err)
		}
		changes, changedFiles := toDomainChanges(diffRes)
		uc := application.NewVerifyMigrationGraph(NewFSRepoLoader(repoDir, "drizzle/out-of-band"))
		out := uc.Execute(context.Background(), application.VerifyGraphInput{
			MigrationsDir: "drizzle",
			OutOfBandDir:  "drizzle/out-of-band",
			BaseRef:       "main",
			HasDiffScope:  true,
			Changes:       changes,
			ChangedFiles:  changedFiles,
		})

		if out.Incomplete || !out.GraphResult.Valid || len(out.GraphResult.Ordered) != 41 {
			t.Fatalf("TC-014 đồ thị 41 bước phải hợp lệ: %+v", out)
		}
		if len(out.HistoryViolations) != 0 {
			t.Fatalf("TC-014 không được có vi phạm lịch sử: %+v", out.HistoryViolations)
		}
		if !slices.Equal(out.DDLScanTargets, []string{"drizzle/0040_orders.sql"}) || len(out.OutOfBandTargets) != 0 {
			t.Fatalf("TC-014 DDLScanTargets/OutOfBandTargets sai: ddl=%v oob=%v", out.DDLScanTargets, out.OutOfBandTargets)
		}
	})
}

func TestIntegration_TC015_RealGitDeleteRenameModifyWithSpacesUTF8(t *testing.T) {
	t.Run("TC-015: bắt D/R/M và bỏ qua CRLF->LF trên đường dẫn có khoảng trắng và UTF-8 trên kho Git thật", func(t *testing.T) {
		repoDir := initGitRepo(t)
		utf8Tag := "0012 người dùng"
		utf8Path := "drizzle/" + utf8Tag + ".sql"
		writeDrizzleFixture(t, repoDir, []string{"0000_init", utf8Tag})
		runGit(t, repoDir, "add", ".")
		runGit(t, repoDir, "commit", "-m", "baseline utf8")

		// (a) Xóa tệp baseline (D)
		runGit(t, repoDir, "checkout", "-b", "pr/delete")
		runGit(t, repoDir, "rm", utf8Path)
		runGit(t, repoDir, "commit", "-m", "delete history")
		outDel := executeRealGitPR(t, repoDir)
		assertHasHistoryKind(t, outDel.HistoryViolations, domain.HistoryViolationDeleted, utf8Path)

		// (b) Đổi tên tệp baseline (R)
		runGit(t, repoDir, "checkout", "-B", "pr/rename", "main")
		runGit(t, repoDir, "mv", utf8Path, "drizzle/0012_users_renamed.sql")
		runGit(t, repoDir, "commit", "-m", "rename history")
		outRen := executeRealGitPR(t, repoDir)
		assertHasHistoryKind(t, outRen.HistoryViolations, domain.HistoryViolationRenamed, utf8Path)

		// (c) Sửa nội dung tệp SQL baseline (M)
		runGit(t, repoDir, "checkout", "-B", "pr/modify", "main")
		writeRepoFile(t, repoDir, utf8Path, "CREATE TABLE t_1 (id int8 PRIMARY KEY);\n")
		runGit(t, repoDir, "add", ".")
		runGit(t, repoDir, "commit", "-m", "modify history")
		outMod := executeRealGitPR(t, repoDir)
		assertHasHistoryKind(t, outMod.HistoryViolations, domain.HistoryViolationModified, utf8Path)

		// (d) Chỉ đổi \n -> \r\n (hash chuẩn hóa \n không đổi) -> 0 vi phạm & 0 DDLScanTargets
		runGit(t, repoDir, "checkout", "-B", "pr/crlf", "main")
		writeRepoFile(t, repoDir, utf8Path, "CREATE TABLE t_1 (id int4 PRIMARY KEY);\r\n")
		runGit(t, repoDir, "add", ".")
		runGit(t, repoDir, "commit", "-m", "crlf only")
		outCRLF := executeRealGitPR(t, repoDir)
		if len(outCRLF.HistoryViolations) != 0 || len(outCRLF.DDLScanTargets) != 0 {
			t.Fatalf("CRLF-only phải có 0 vi phạm và 0 DDLScanTargets, nhận hist=%+v ddl=%v", outCRLF.HistoryViolations, outCRLF.DDLScanTargets)
		}
	})
}

func executeRealGitPR(t *testing.T, repoDir string) application.VerifyGraphOutput {
	t.Helper()
	diffRes, err := gitdiff.ChangedFiles(repoDir, "main")
	if err != nil {
		t.Fatalf("gitdiff.ChangedFiles thất bại: %v", err)
	}
	changes, changedFiles := toDomainChanges(diffRes)
	return application.NewVerifyMigrationGraph(NewFSRepoLoader(repoDir, "drizzle/out-of-band")).Execute(
		context.Background(),
		application.VerifyGraphInput{
			MigrationsDir: "drizzle",
			OutOfBandDir:  "drizzle/out-of-band",
			BaseRef:       "main",
			HasDiffScope:  true,
			Changes:       changes,
			ChangedFiles:  changedFiles,
		},
	)
}

func assertHasHistoryKind(t *testing.T, vs []domain.HistoryViolation, want domain.HistoryViolationKind, file string) {
	t.Helper()
	for _, v := range vs {
		if v.Kind == want && v.ArtifactFile == file {
			return
		}
	}
	t.Fatalf("thiếu vi phạm %s cho %q trong %+v", want, file, vs)
}
