package infrastructure

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/pgparse"
)

func TestDetectRLSActivation_PolicyModesAndInvalidMode(t *testing.T) {
	t.Run("che do off luon tat voi 0 IO ke ca workDir khong ton tai", func(t *testing.T) {
		got, err := DetectRLSActivation(context.Background(), DetectRequest{
			Mode:    " OFF ",
			WorkDir: "/duong-dan-khong-ton-tai-de-chung-minh-0-io",
		})
		if err != nil {
			t.Fatalf("không mong đợi lỗi khi mode=off: %v", err)
		}
		if got.Enabled || got.Reason != ReasonPolicyOff {
			t.Fatalf("kỳ vọng Enabled=false Reason=%q, nhận %+v", ReasonPolicyOff, got)
		}
	})

	t.Run("che do on luon bat bat chap kho rong", func(t *testing.T) {
		got, err := DetectRLSActivation(context.Background(), DetectRequest{
			Mode:    "on",
			WorkDir: t.TempDir(),
		})
		if err != nil {
			t.Fatalf("không mong đợi lỗi khi mode=on: %v", err)
		}
		if !got.Enabled || got.Reason != ReasonPolicyOn {
			t.Fatalf("kỳ vọng Enabled=true Reason=%q, nhận %+v", ReasonPolicyOn, got)
		}
	})

	t.Run("che do la tra loi tinh va khong ro gia tri dau vao tho", func(t *testing.T) {
		secretMode := "custom_secret_token_42"
		_, err := DetectRLSActivation(context.Background(), DetectRequest{
			Mode:    secretMode,
			WorkDir: t.TempDir(),
		})
		if err == nil {
			t.Fatal("kỳ vọng trả lỗi khi mode ngoài {auto,on,off}")
		}
		if strings.Contains(err.Error(), secretMode) {
			t.Fatalf("thông điệp lỗi không được rò đầu vào thô: %q", err.Error())
		}
	})
}

func TestDetectRLSActivation_AutoHonoNoFalsePositive(t *testing.T) {
	workDir := t.TempDir()
	honoSQL := strings.Join([]string{
		"-- ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;",
		"/* CREATE POLICY p_fake ON public.users USING (true); */",
		"CREATE TABLE public.users (",
		"  id text PRIMARY KEY,",
		"  note text DEFAULT 'ENABLE ROW LEVEL SECURITY; CREATE POLICY fake'",
		");",
	}, "\n")
	writeTestFile(t, workDir, "drizzle/0000_init.sql", honoSQL)

	got, err := DetectRLSActivation(context.Background(), DetectRequest{
		Mode:            "auto",
		WorkDir:         workDir,
		HistorySQLPaths: []string{"drizzle/0000_init.sql"},
	})
	if err != nil {
		t.Fatalf("không mong đợi lỗi trên kho Hono thường: %v", err)
	}
	if got.Enabled || got.Reason != ReasonInactive {
		t.Fatalf("kho Hono chứa comment/literal bẫy phải tắt RLS, nhận %+v", got)
	}
}

func TestDetectRLSActivation_AutoSupabaseConfigAndSymlink(t *testing.T) {
	t.Run("tep thuong supabase/config.toml kich hoat RLS", func(t *testing.T) {
		workDir := t.TempDir()
		writeTestFile(t, workDir, "supabase/config.toml", "project_id = \"demo\"\n")

		got, err := DetectRLSActivation(context.Background(), DetectRequest{Mode: "auto", WorkDir: workDir})
		if err != nil {
			t.Fatalf("không mong đợi lỗi: %v", err)
		}
		if !got.Enabled || got.Reason != ReasonSupabaseConfig {
			t.Fatalf("kỳ vọng bật RLS theo supabase_config, nhận %+v", got)
		}
	})

	t.Run("chan symlink va thu muc gia mao supabase/config.toml", func(t *testing.T) {
		workDir := t.TempDir()
		writeTestFile(t, workDir, "real.toml", "project_id = \"trap\"\n")
		if err := os.MkdirAll(filepath.Join(workDir, "supabase"), 0o750); err != nil {
			t.Fatalf("tạo thư mục supabase thất bại: %v", err)
		}
		if err := os.Symlink(filepath.Join(workDir, "real.toml"), filepath.Join(workDir, "supabase", "config.toml")); err != nil {
			t.Fatalf("tạo symlink thất bại: %v", err)
		}
		got, err := DetectRLSActivation(context.Background(), DetectRequest{Mode: "auto", WorkDir: workDir})
		if err != nil || got.Enabled {
			t.Fatalf("symlink supabase/config.toml không được kích hoạt RLS: got=%+v err=%v", got, err)
		}

		dirCase := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dirCase, "supabase", "config.toml"), 0o750); err != nil {
			t.Fatalf("tạo thư mục giả mạo thất bại: %v", err)
		}
		gotDir, err := DetectRLSActivation(context.Background(), DetectRequest{Mode: "auto", WorkDir: dirCase})
		if err != nil || gotDir.Enabled {
			t.Fatalf("thư mục supabase/config.toml không được kích hoạt RLS: got=%+v err=%v", gotDir, err)
		}
	})
}

func TestDetectRLSActivation_GitBaseRefAntiBypassAndHistory(t *testing.T) {
	t.Run("PR xoa supabase/config.toml van bi bat khi nhanh main con tep", func(t *testing.T) {
		repo := initGitTestRepo(t)
		writeTestFile(t, repo, "supabase/config.toml", "project_id = \"prod\"\n")
		gitCommitAll(t, repo, "khoi tao supabase config")
		if err := os.Remove(filepath.Join(repo, "supabase", "config.toml")); err != nil {
			t.Fatalf("xóa supabase/config.toml trên working tree thất bại: %v", err)
		}

		got, err := DetectRLSActivation(context.Background(), DetectRequest{Mode: "auto", WorkDir: repo, BaseRef: "main"})
		if err != nil {
			t.Fatalf("không mong đợi lỗi khi kiểm tra main: %v", err)
		}
		if !got.Enabled || got.Reason != ReasonSupabaseConfig {
			t.Fatalf("PR xóa supabase/config.toml phải vẫn kích hoạt RLS theo main, nhận %+v", got)
		}
	})

	t.Run("dogfood-06: nhanh main co ENABLE ROW LEVEL SECURITY kich hoat RLS", func(t *testing.T) {
		repo := initGitTestRepo(t)
		writeTestFile(t, repo, "drizzle/0000_rls.sql",
			"CREATE TABLE public.orders (id uuid PRIMARY KEY);\nALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;\n")
		gitCommitAll(t, repo, "lich su baseline co RLS")
		writeTestFile(t, repo, "drizzle/0001_pr.sql", "CREATE TABLE public.invoices (id uuid PRIMARY KEY);\n")

		got, err := DetectRLSActivation(context.Background(), DetectRequest{
			Mode:             "auto",
			WorkDir:          repo,
			BaseRef:          "main",
			BaselineSQLPaths: []string{"drizzle/0000_rls.sql"},
			HistorySQLPaths:  []string{"drizzle/0000_rls.sql", "drizzle/0001_pr.sql"},
		})
		if err != nil || !got.Enabled || got.Reason != ReasonHistorySQL {
			t.Fatalf("kỳ vọng bật RLS theo history_sql từ main, nhận got=%+v err=%v", got, err)
		}
	})

	t.Run("chi PR moi them RLS con main khong co thi auto giu tat", func(t *testing.T) {
		repo := initGitTestRepo(t)
		writeTestFile(t, repo, "drizzle/0000_base.sql", "CREATE TABLE public.items (id uuid PRIMARY KEY);\n")
		gitCommitAll(t, repo, "baseline khong co RLS")
		writeTestFile(t, repo, "drizzle/0001_pr.sql", "ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;\n")

		got, err := DetectRLSActivation(context.Background(), DetectRequest{
			Mode:             "auto",
			WorkDir:          repo,
			BaseRef:          "main",
			BaselineSQLPaths: []string{"drizzle/0000_base.sql"},
			HistorySQLPaths:  []string{"drizzle/0000_base.sql", "drizzle/0001_pr.sql"},
		})
		if err != nil || got.Enabled {
			t.Fatalf("chỉ PR mới thêm RLS không được tự kích hoạt khi main chưa có RLS: got=%+v err=%v", got, err)
		}
	})
}

func TestDetectRLSActivation_DisableDiffCreatePolicyAndParseError(t *testing.T) {
	t.Run("BaseRef rong voi CREATE POLICY trong lich su kich hoat RLS", func(t *testing.T) {
		workDir := t.TempDir()
		writeTestFile(t, workDir, "migrations/001.sql",
			"CREATE TABLE public.docs (id uuid PRIMARY KEY);\nCREATE POLICY docs_owner ON public.docs FOR SELECT USING (true);\n")

		got, err := DetectRLSActivation(context.Background(), DetectRequest{
			Mode:            "",
			WorkDir:         workDir,
			HistorySQLPaths: []string{"migrations/001.sql"},
		})
		if err != nil || !got.Enabled || got.Reason != ReasonHistorySQL {
			t.Fatalf("kỳ vọng bật RLS theo CREATE POLICY trong HistorySQLPaths, nhận got=%+v err=%v", got, err)
		}
	})

	t.Run("SQL lich su sai cu phap tra loi parse va 0% ro PII theo BR-012", func(t *testing.T) {
		workDir := t.TempDir()
		piiTrap := "PII_SECRET_EMAIL_998877@corp.internal"
		writeTestFile(t, workDir, "migrations/broken.sql", "CREATE TABLE broken (id text DEFAULT '"+piiTrap+"'")

		_, err := DetectRLSActivation(context.Background(), DetectRequest{
			Mode:            "auto",
			WorkDir:         workDir,
			HistorySQLPaths: []string{"migrations/broken.sql"},
		})
		if err == nil {
			t.Fatal("kỳ vọng trả lỗi parse rõ ràng khi SQL lịch sử sai cú pháp")
		}
		var diag *pgparse.ParseDiagnostic
		if !errors.As(err, &diag) || diag.RuleID != pgparse.RuleIDParseError {
			t.Fatalf("kỳ vọng lỗi được bọc qua ParseDiagnostic NG-DB-PARSE-001, nhận %T: %v", err, err)
		}
		if strings.Contains(err.Error(), piiTrap) {
			t.Fatalf("vi phạm BR-012: thông điệp lỗi làm rò chuỗi PII gốc: %q", err.Error())
		}
	})
}

func writeTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("tạo thư mục %s thất bại: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("ghi tệp %s thất bại: %v", rel, err)
	}
}

func initGitTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGitTest(t, dir, "init", "-b", "main")
	runGitTest(t, dir, "config", "user.name", "NilGate Test")
	runGitTest(t, dir, "config", "user.email", "test@nilgate.local")
	return dir
}

func gitCommitAll(t *testing.T, dir, msg string) {
	t.Helper()
	runGitTest(t, dir, "add", "-A")
	runGitTest(t, dir, "commit", "-m", msg)
}

func runGitTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("lệnh git %v thất bại: %v\n%s", args, err, string(out))
	}
}
