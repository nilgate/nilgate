package infrastructure

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSQLContainsRLSActivationAST_Variants(t *testing.T) {
	cases := []struct {
		name string
		sql  string
		want bool
	}{
		{name: "chuoi rong", sql: "", want: false},
		{name: "disable RLS khong kich hoat", sql: "ALTER TABLE public.t DISABLE ROW LEVEL SECURITY;", want: false},
		{name: "force RLS kich hoat", sql: "ALTER TABLE public.t FORCE ROW LEVEL SECURITY;", want: true},
		{name: "create policy kich hoat", sql: "CREATE POLICY p1 ON public.t USING (true);", want: true},
		{name: "comment va literal bay", sql: "-- ENABLE ROW LEVEL SECURITY\nSELECT 'CREATE POLICY p ON t';", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SQLContainsRLSActivationAST(tc.sql)
			if err != nil {
				t.Fatalf("không mong đợi lỗi: %v", err)
			}
			if got != tc.want {
				t.Fatalf("kỳ vọng %v, nhận %v", tc.want, got)
			}
		})
	}
}

func TestDetectRLSActivation_RejectsInvalidInputs(t *testing.T) {
	if _, err := DetectRLSActivation(context.Background(), DetectRequest{Mode: "auto"}); !errors.Is(err, errEmptyWorkDir) {
		t.Fatalf("kỳ vọng errEmptyWorkDir, nhận %v", err)
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := DetectRLSActivation(canceledCtx, DetectRequest{Mode: "auto", WorkDir: t.TempDir()}); !errors.Is(err, context.Canceled) {
		t.Fatalf("kỳ vọng context.Canceled, nhận %v", err)
	}
	repo := initGitTestRepo(t)
	writeTestFile(t, repo, "README.md", "hi\n")
	gitCommitAll(t, repo, "init")
	if _, err := DetectRLSActivation(context.Background(), DetectRequest{
		Mode:    "auto",
		WorkDir: repo,
		BaseRef: "--upload-pack=evil",
	}); err == nil {
		t.Fatal("kỳ vọng chặn BaseRef bắt đầu bằng dấu gạch ngang")
	}
}

func TestDetectRLSActivation_WorkDirSecurityGuards(t *testing.T) {
	workDir := t.TempDir()
	writeTestFile(t, workDir, "migrations/real.sql", "SELECT 1;\n")
	if err := os.Symlink(filepath.Join(workDir, "migrations", "real.sql"), filepath.Join(workDir, "migrations", "link.sql")); err != nil {
		t.Fatalf("tạo symlink SQL thất bại: %v", err)
	}

	if _, err := DetectRLSActivation(context.Background(), DetectRequest{
		Mode:            "auto",
		WorkDir:         workDir,
		HistorySQLPaths: []string{"../escape.sql"},
	}); !errors.Is(err, errInvalidRepoPath) {
		t.Fatalf("kỳ vọng errInvalidRepoPath với traversal, nhận %v", err)
	}
	if _, err := DetectRLSActivation(context.Background(), DetectRequest{
		Mode:            "auto",
		WorkDir:         workDir,
		HistorySQLPaths: []string{"migrations/link.sql"},
	}); !errors.Is(err, errUnsafeSQLFile) {
		t.Fatalf("kỳ vọng errUnsafeSQLFile với symlink SQL, nhận %v", err)
	}

	prevLimit := maxRLSFileBytes
	maxRLSFileBytes = 16
	t.Cleanup(func() { maxRLSFileBytes = prevLimit })
	writeTestFile(t, workDir, "migrations/big.sql", strings.Repeat("SELECT 1;\n", 4))
	if _, err := DetectRLSActivation(context.Background(), DetectRequest{
		Mode:            "auto",
		WorkDir:         workDir,
		HistorySQLPaths: []string{"migrations/big.sql"},
	}); !errors.Is(err, errSQLFileTooLarge) {
		t.Fatalf("kỳ vọng errSQLFileTooLarge khi vượt trần kích thước, nhận %v", err)
	}
}

func TestDetectRLSActivation_GitTreeSecurityGuards(t *testing.T) {
	repo := initGitTestRepo(t)
	writeTestFile(t, repo, "migrations/real.sql", strings.Repeat("SELECT 1;\n", 4))
	if err := os.Symlink("real.sql", filepath.Join(repo, "migrations", "sym.sql")); err != nil {
		t.Fatalf("tạo symlink trong git repo thất bại: %v", err)
	}
	gitCommitAll(t, repo, "commit symlink va sql")

	if _, err := DetectRLSActivation(context.Background(), DetectRequest{
		Mode:             "auto",
		WorkDir:          repo,
		BaseRef:          "main",
		BaselineSQLPaths: []string{"migrations/sym.sql"},
	}); !errors.Is(err, errUnsafeSQLFile) {
		t.Fatalf("kỳ vọng errUnsafeSQLFile với symlink trong Git tree, nhận %v", err)
	}

	prevLimit := maxRLSFileBytes
	maxRLSFileBytes = 16
	t.Cleanup(func() { maxRLSFileBytes = prevLimit })
	if _, err := DetectRLSActivation(context.Background(), DetectRequest{
		Mode:             "auto",
		WorkDir:          repo,
		BaseRef:          "main",
		BaselineSQLPaths: []string{"migrations/real.sql"},
	}); !errors.Is(err, errSQLFileTooLarge) {
		t.Fatalf("kỳ vọng errSQLFileTooLarge với blob Git vượt trần, nhận %v", err)
	}
}
