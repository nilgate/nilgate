package infrastructure

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

func TestIntegration_TC018_UnsupportedMetadataAndV1Detection(t *testing.T) {
	t.Run("TC-018: snapshot version 99 và JSON hỏng chứa bẫy PII trả INCOMPLETE với 0 byte rò rỉ", func(t *testing.T) {
		bundle := synthetic.NewGenerator(42).BuildTrapBundle()
		repoDir := initGitRepo(t)
		writeDrizzleFixture(t, repoDir, []string{"0000_init"})
		writeRepoFile(t, repoDir, "drizzle/meta/0000_snapshot.json", `{"id":"u1","prevId":"00000000-0000-0000-0000-000000000000","version":"99","dialect":"postgresql"}`)

		uc := application.NewVerifyMigrationGraph(NewFSRepoLoader(repoDir, ""))
		out99 := uc.Execute(context.Background(), application.VerifyGraphInput{MigrationsDir: "drizzle"})
		if !out99.Incomplete || len(out99.IncompleteDiagnostics) == 0 ||
			out99.IncompleteDiagnostics[0].Kind != application.ReasonUnsupportedSnapshotVersion ||
			out99.IncompleteDiagnostics[0].Version != "99" {
			t.Fatalf("TC-018 version 99 phải trả INCOMPLETE ReasonUnsupportedSnapshotVersion: %+v", out99)
		}

		// JSON hỏng chứa bẫy PII -> ReasonInvalidJSON, 0 byte PII.
		writeRepoFile(t, repoDir, "drizzle/meta/_journal.json", `{"broken": "`+bundle.CCCD+` `+bundle.DSN)
		outCorrupt := uc.Execute(context.Background(), application.VerifyGraphInput{MigrationsDir: "drizzle"})
		if !outCorrupt.Incomplete || len(outCorrupt.IncompleteDiagnostics) == 0 ||
			outCorrupt.IncompleteDiagnostics[0].Kind != application.ReasonInvalidJSON {
			t.Fatalf("JSON hỏng phải trả ReasonInvalidJSON: %+v", outCorrupt)
		}
		for _, d := range outCorrupt.IncompleteDiagnostics {
			if strings.Contains(d.File, bundle.CCCD) || strings.Contains(d.Version, bundle.CCCD) || strings.Contains(d.Version, bundle.DSN) {
				t.Fatalf("chẩn đoán rò rỉ bẫy PII: %+v", d)
			}
		}
	})

	t.Run("nhận diện bố cục drizzle-dag-v1 (thư mục con snapshot.json + migration.sql) trả ProfileDrizzleDAGV1", func(t *testing.T) {
		repoDir := initGitRepo(t)
		writeRepoFile(t, repoDir, "drizzle/20261211_init/migration.sql", "CREATE TABLE v1_t (id int4 PRIMARY KEY);\n")
		writeRepoFile(t, repoDir, "drizzle/20261211_init/snapshot.json", `{"id":"v1-1","prevIds":["00000000-0000-0000-0000-000000000000"],"version":"8","dialect":"postgresql"}`)

		loader := NewFSRepoLoader(repoDir, "")
		loaded, err := loader.LoadCurrent(context.Background(), "drizzle", domain.ProfileAuto)
		if err != nil {
			t.Fatalf("LoadCurrent v1 thất bại: %v", err)
		}
		if !loaded.Exists || loaded.DetectedProfile != domain.ProfileDrizzleDAGV1 {
			t.Fatalf("phải nhận diện ProfileDrizzleDAGV1, nhận %+v", loaded)
		}

		out := application.NewVerifyMigrationGraph(loader).Execute(context.Background(), application.VerifyGraphInput{MigrationsDir: "drizzle"})
		if out.Incomplete || !out.GraphResult.Valid || out.ResolvedProfile != domain.ProfileDrizzleDAGV1 {
			t.Fatalf("drizzle-dag-v1 hợp lệ phải PASS không INCOMPLETE: %+v", out)
		}
	})
}

func TestIntegration_DAGV1GitMergeBranch(t *testing.T) {
	t.Run("kho Git thật drizzle-dag-v1 có 2 nhánh baseline và nút merge PR chạy xanh qua FSRepoLoader", func(t *testing.T) {
		repoDir := initGitRepo(t)
		writeRepoFile(t, repoDir, "drizzle/20260401_root/migration.sql", "CREATE TABLE accounts (id int4 PRIMARY KEY);\n")
		writeRepoFile(t, repoDir, "drizzle/20260401_root/snapshot.json", `{"id":"v1-root","prevIds":["00000000-0000-0000-0000-000000000000"],"version":"8","dialect":"postgresql"}`)
		writeRepoFile(t, repoDir, "drizzle/20260402_a/migration.sql", "CREATE TABLE payments (id int4 PRIMARY KEY);\n")
		writeRepoFile(t, repoDir, "drizzle/20260402_a/snapshot.json", `{"id":"v1-a","prevIds":["v1-root"],"version":"8","dialect":"postgresql"}`)
		writeRepoFile(t, repoDir, "drizzle/20260403_b/migration.sql", "CREATE TABLE invoices (id int4 PRIMARY KEY);\n")
		writeRepoFile(t, repoDir, "drizzle/20260403_b/snapshot.json", `{"id":"v1-b","prevIds":["v1-root"],"version":"8","dialect":"postgresql"}`)
		runGit(t, repoDir, "add", ".")
		runGit(t, repoDir, "commit", "-m", "baseline v1 two branches")

		writeRepoFile(t, repoDir, "drizzle/20260410_merge/migration.sql", "CREATE TABLE checkout_links (id int4 PRIMARY KEY);\n")
		writeRepoFile(t, repoDir, "drizzle/20260410_merge/snapshot.json", `{"id":"v1-merge","prevIds":["v1-a","v1-b"],"version":"8","dialect":"postgresql"}`)

		out := application.NewVerifyMigrationGraph(NewFSRepoLoader(repoDir, "")).Execute(
			context.Background(),
			application.VerifyGraphInput{
				MigrationsDir: "drizzle", BaseRef: "main", HasDiffScope: true,
				Changes: []domain.HistoryFileChange{
					{Op: domain.ChangeAdded, Path: "drizzle/20260410_merge/migration.sql"},
					{Op: domain.ChangeAdded, Path: "drizzle/20260410_merge/snapshot.json"},
				},
			},
		)
		if out.Incomplete || !out.GraphResult.Valid || out.ResolvedProfile != domain.ProfileDrizzleDAGV1 || len(out.GraphResult.Ordered) != 4 {
			t.Fatalf("merge v1 trên kho Git thật phải PASS 4 nút: %+v", out)
		}
		if len(out.HistoryViolations) != 0 || len(out.DDLScanTargets) != 1 || out.DDLScanTargets[0] != "drizzle/20260410_merge/migration.sql" {
			t.Fatalf("lịch sử hoặc tập quét DDL PR trên kho Git v1 không khớp: hist=%+v targets=%v", out.HistoryViolations, out.DDLScanTargets)
		}
	})
}

func TestIntegration_SecuritySymlinkAndTraversal(t *testing.T) {
	t.Run("chặn fail-closed symlink trên working tree, symlink 120000 trên cây Git và path traversal", func(t *testing.T) {
		// 1. Symlink trên working tree -> LoadCurrent lỗi -> INCOMPLETE.
		fsRepo := initGitRepo(t)
		writeDrizzleFixture(t, fsRepo, []string{"0000_init"})
		outside := filepath.Join(t.TempDir(), "secret.sql")
		if err := os.WriteFile(outside, []byte("SELECT 1;"), 0o600); err != nil {
			t.Fatalf("ghi tệp ngoài kho: %v", err)
		}
		if err := os.Symlink(outside, filepath.Join(fsRepo, "drizzle", "0001_link.sql")); err != nil {
			t.Fatalf("tạo symlink working tree: %v", err)
		}
		outFS := application.NewVerifyMigrationGraph(NewFSRepoLoader(fsRepo, "")).Execute(
			context.Background(),
			application.VerifyGraphInput{MigrationsDir: "drizzle"},
		)
		if !outFS.Incomplete {
			t.Fatalf("symlink trên working tree phải bị chặn fail-closed INCOMPLETE: %+v", outFS)
		}

		// 2. Symlink mode 120000 commit sẵn trên cây Git baseCommitSha -> LoadBaseline lỗi -> INCOMPLETE.
		gitRepo := initGitRepo(t)
		writeDrizzleFixture(t, gitRepo, []string{"0000_init"})
		if err := os.Symlink("0000_init.sql", filepath.Join(gitRepo, "drizzle", "0001_sym.sql")); err != nil {
			t.Fatalf("tạo symlink trong kho Git: %v", err)
		}
		runGit(t, gitRepo, "add", ".")
		runGit(t, gitRepo, "commit", "-m", "commit symlink 120000")
		if err := os.Remove(filepath.Join(gitRepo, "drizzle", "0001_sym.sql")); err != nil {
			t.Fatalf("xóa symlink trên working tree: %v", err)
		}
		outGit := application.NewVerifyMigrationGraph(NewFSRepoLoader(gitRepo, "")).Execute(
			context.Background(),
			application.VerifyGraphInput{MigrationsDir: "drizzle", BaseRef: "main"},
		)
		if !outGit.Incomplete {
			t.Fatalf("symlink 120000 trên cây Git baseline phải bị chặn fail-closed INCOMPLETE: %+v", outGit)
		}

		// 3. Path traversal ".." -> bị chặn fail-closed.
		loader := NewFSRepoLoader(fsRepo, "")
		if _, err := loader.LoadCurrent(context.Background(), "../escape", domain.ProfileAuto); err == nil {
			t.Fatal("LoadCurrent phải từ chối đường dẫn traversal ../escape")
		}
		if _, err := loader.ListOutOfBandSQL(context.Background(), "../escape"); err == nil {
			t.Fatal("ListOutOfBandSQL phải từ chối đường dẫn traversal ../escape")
		}
	})
}

func TestIntegration_SecurityParentDirSymlink(t *testing.T) {
	t.Run("chặn fail-closed symlink thư mục cha (drizzle/meta là symlink)", func(t *testing.T) {
		repoDir := initGitRepo(t)
		outsideMeta := t.TempDir()
		if err := os.MkdirAll(filepath.Join(repoDir, "drizzle"), 0o755); err != nil {
			t.Fatalf("tạo drizzle/: %v", err)
		}
		if err := os.Symlink(outsideMeta, filepath.Join(repoDir, "drizzle", "meta")); err != nil {
			t.Fatalf("tạo symlink drizzle/meta: %v", err)
		}
		if _, err := NewFSRepoLoader(repoDir, "").LoadCurrent(context.Background(), "drizzle", domain.ProfileAuto); !errors.Is(err, errUnsafeFileEntry) {
			t.Fatalf("symlink thư mục cha drizzle/meta phải bị chặn errUnsafeFileEntry, nhận %v", err)
		}
	})
}

func TestIntegration_SecurityOversizedBlobNoDeadlock(t *testing.T) {
	t.Run("cả fsTreeReader lẫn gitTreeReader từ chối tệp vượt ngưỡng nhanh không deadlock pipe", func(t *testing.T) {
		repoDir := initGitRepo(t)
		writeDrizzleFixture(t, repoDir, []string{"0000_init"})
		// 128 KiB lớn hơn OS pipe buffer (64 KiB) để phơi bày lỗi deadlock nếu không hủy/đọc header trước.
		writeRepoFile(t, repoDir, "drizzle/0000_init.sql", "SELECT 1;\n"+strings.Repeat("-- pad\n", 20000))
		runGit(t, repoDir, "add", ".")
		runGit(t, repoDir, "commit", "-m", "oversized sql")

		origLimit := maxMigrationFileBytes
		maxMigrationFileBytes = 1024
		defer func() { maxMigrationFileBytes = origLimit }()

		loader := NewFSRepoLoader(repoDir, "")
		ctxFS, cancelFS := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelFS()
		if _, err := loader.LoadCurrent(ctxFS, "drizzle", domain.ProfileAuto); !errors.Is(err, errFileTooLarge) {
			t.Fatalf("fsTreeReader phải trả errFileTooLarge nhanh không deadlock, nhận %v", err)
		}

		ctxGit, cancelGit := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelGit()
		start := time.Now()
		_, err := loader.LoadBaseline(ctxGit, "main", "drizzle", domain.ProfileAuto)
		elapsed := time.Since(start)
		if !errors.Is(err, errFileTooLarge) {
			t.Fatalf("gitTreeReader phải trả errFileTooLarge nhanh không deadlock (elapsed=%v), nhận %v", elapsed, err)
		}
		if elapsed >= 4*time.Second {
			t.Fatalf("gitTreeReader xử lý blob vượt ngưỡng quá chậm: %v", elapsed)
		}
	})
}
