package gitdiff

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func runGitTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=tester",
		"GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=tester",
		"GIT_COMMITTER_EMAIL=tester@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v thất bại: %v\n%s", args, err, string(out))
	}
}

func TestChangedFilesSinceBase(t *testing.T) {
	dir := t.TempDir()
	runGitTest(t, dir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "0000_init.sql"), []byte("SELECT 1;"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, dir, "add", "0000_init.sql")
	runGitTest(t, dir, "commit", "-m", "initial")

	runGitTest(t, dir, "checkout", "-b", "feat/migration")
	if err := os.WriteFile(filepath.Join(dir, "0001_new.sql"), []byte("SELECT 2;"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, dir, "add", "0001_new.sql")
	runGitTest(t, dir, "commit", "-m", "add migration")
	if err := os.WriteFile(filepath.Join(dir, "0002_untracked.sql"), []byte("SELECT 3;"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ChangedFiles(dir, "main")
	if err != nil {
		t.Fatalf("ChangedFiles thất bại: %v", err)
	}
	if res.Files["0000_init.sql"] || !res.Files["0001_new.sql"] || !res.Files["0002_untracked.sql"] {
		t.Fatalf("kết quả Files không khớp: %+v", res.Files)
	}
}

func TestChangedFilesSpacesUTF8RenameDeleteModifyAndCopy(t *testing.T) {
	t.Run("bắt đủ A/M/R/D trên tên tệp có dấu cách và tiếng Việt UTF-8 bằng --name-status -z", func(t *testing.T) {
		dir := t.TempDir()
		runGitTest(t, dir, "init", "-b", "main")
		if err := os.MkdirAll(filepath.Join(dir, "migrations"), 0o700); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{
			"migrations/000 cũ.sql":       "CREATE TABLE t0 (id int);\n",
			"migrations/001 bang moi.sql": "CREATE TABLE t1 (id int, name text, bio text);\n",
			"migrations/003 sua doi.sql":  "CREATE TABLE t3 (id int);\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		runGitTest(t, dir, "add", ".")
		runGitTest(t, dir, "commit", "-m", "nhánh chuẩn có tệp UTF-8 và dấu cách")

		runGitTest(t, dir, "checkout", "-b", "pr/utf8")
		if err := os.Remove(filepath.Join(dir, "migrations", "000 cũ.sql")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(dir, "migrations", "001 bang moi.sql"), filepath.Join(dir, "migrations", "001 bảng mới.sql")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "migrations", "003 sua doi.sql"), []byte("CREATE TABLE t3 (id bigint);\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, dir, "add", "-A")
		runGitTest(t, dir, "commit", "-m", "xóa, đổi tên và sửa tệp UTF-8")
		if err := os.WriteFile(filepath.Join(dir, "migrations", "002 có dấu cách.sql"), []byte("SELECT 1;\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := ChangedFiles(dir, "main")
		if err != nil {
			t.Fatalf("ChangedFiles thất bại: %v", err)
		}
		if !res.Files["migrations/001 bảng mới.sql"] || !res.Files["migrations/002 có dấu cách.sql"] || !res.Files["migrations/003 sua doi.sql"] || res.Files["migrations/000 cũ.sql"] {
			t.Fatalf("Files không khớp: %+v", res.Files)
		}
		byPath := make(map[string]FileChange, len(res.Changes))
		for _, ch := range res.Changes {
			byPath[ch.Path] = ch
		}
		if d := byPath["migrations/000 cũ.sql"]; d.Status != StatusDeleted {
			t.Fatalf("thiếu sự kiện xóa D cho 000 cũ.sql: %+v", res.Changes)
		}
		if r := byPath["migrations/001 bảng mới.sql"]; r.Status != StatusRenamed || r.OldPath != "migrations/001 bang moi.sql" {
			t.Fatalf("thiếu sự kiện đổi tên R kèm OldPath: %+v", r)
		}
		if m := byPath["migrations/003 sua doi.sql"]; m.Status != StatusModified {
			t.Fatalf("thiếu sự kiện sửa M: %+v", m)
		}
		if a := byPath["migrations/002 có dấu cách.sql"]; a.Status != StatusAdded {
			t.Fatalf("thiếu sự kiện thêm A cho tệp untracked: %+v", a)
		}
	})
}

func TestChangedFilesOptionInjectionAndParseNameStatusZ(t *testing.T) {
	t.Run("chặn baseRef rỗng, chứa khoảng trắng, tiền tố ^ hoặc ký tự điều khiển", func(t *testing.T) {
		dir := t.TempDir()
		for _, badRef := range []string{"", "  ", "--help", "-n", "^main", "main branch", "main\x00", "main\x07", "main\x1b"} {
			if _, err := ChangedFiles(dir, badRef); err == nil {
				t.Fatalf("baseRef %q phải bị từ chối", badRef)
			}
		}
		if got := normalizeDiffPath("./migrations/001.sql"); got != "migrations/001.sql" {
			t.Fatalf("normalizeDiffPath sai: %q", got)
		}
	})

	t.Run("parseNameStatusZ giải mã C100, R095 và báo lỗi bản ghi cụt hoặc rỗng đường dẫn", func(t *testing.T) {
		raw := []byte("C100\x00old file.sql\x00new copy.sql\x00R095\x00a.sql\x00b.sql\x00D\x00gone.sql\x00")
		changes, err := parseNameStatusZ(raw)
		if err != nil || len(changes) != 3 {
			t.Fatalf("parseNameStatusZ thất bại: err=%v changes=%+v", err, changes)
		}
		if changes[0].Status != StatusCopied || changes[0].Score != 100 || changes[0].OldPath != "old file.sql" || changes[0].Path != "new copy.sql" {
			t.Fatalf("bản ghi C100 sai: %+v", changes[0])
		}
		for _, bad := range [][]byte{[]byte("R100\x00only_one_path\x00"), []byte("M\x00"), []byte("M\x00\x00"), []byte("R100\x00\x00b.sql\x00")} {
			if _, err := parseNameStatusZ(bad); err == nil {
				t.Fatalf("bản ghi hỏng %q phải trả lỗi", string(bad))
			}
		}
	})
}

func TestChangedFilesSubdirRelativeAndDeletedRecreated(t *testing.T) {
	t.Run("chạy từ thư mục con monorepo trả đường dẫn tương đối theo workDir và bỏ tệp ngoài thư mục con", func(t *testing.T) {
		repo := t.TempDir()
		runGitTest(t, repo, "init", "-b", "main")
		subDir := filepath.Join(repo, "sub")
		if err := os.MkdirAll(subDir, 0o700); err != nil {
			t.Fatal(err)
		}
		for rel, body := range map[string]string{"root.sql": "SELECT 1;\n", "sub/0010_sub.sql": "SELECT 2;\n"} {
			if err := os.WriteFile(filepath.Join(repo, filepath.FromSlash(rel)), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		runGitTest(t, repo, "add", ".")
		runGitTest(t, repo, "commit", "-m", "khởi tạo monorepo")

		runGitTest(t, repo, "checkout", "-b", "pr/sub")
		_ = os.WriteFile(filepath.Join(repo, "root.sql"), []byte("SELECT 99;\n"), 0o600)
		_ = os.WriteFile(filepath.Join(subDir, "0010_sub.sql"), []byte("SELECT 22;\n"), 0o600)
		runGitTest(t, repo, "add", ".")
		runGitTest(t, repo, "commit", "-m", "sửa cả root và sub")
		_ = os.WriteFile(filepath.Join(subDir, "0011_untracked.sql"), []byte("SELECT 3;\n"), 0o600)

		res, err := ChangedFiles(subDir, "main")
		if err != nil {
			t.Fatalf("ChangedFiles từ thư mục con thất bại: %v", err)
		}
		if !res.Files["0010_sub.sql"] || !res.Files["0011_untracked.sql"] || res.Files["root.sql"] || res.Files["sub/0010_sub.sql"] {
			t.Fatalf("đường dẫn từ thư mục con không khớp workDir: %+v", res.Files)
		}
	})

	t.Run("git rm rồi tạo lại tệp untracked cùng đường dẫn gộp thành 1 bản ghi StatusModified", func(t *testing.T) {
		repo := t.TempDir()
		runGitTest(t, repo, "init", "-b", "main")
		_ = os.WriteFile(filepath.Join(repo, "0001_old.sql"), []byte("SELECT 1;\n"), 0o600)
		runGitTest(t, repo, "add", "0001_old.sql")
		runGitTest(t, repo, "commit", "-m", "base")

		runGitTest(t, repo, "checkout", "-b", "pr/recreate")
		runGitTest(t, repo, "rm", "0001_old.sql")
		runGitTest(t, repo, "commit", "-m", "xóa 0001_old.sql")
		_ = os.WriteFile(filepath.Join(repo, "0001_old.sql"), []byte("SELECT 2;\n"), 0o600)

		res, err := ChangedFiles(repo, "main")
		if err != nil {
			t.Fatalf("ChangedFiles thất bại: %v", err)
		}
		if !res.Files["0001_old.sql"] || len(res.Changes) != 1 || res.Changes[0].Status != StatusModified {
			t.Fatalf("kỳ vọng đúng 1 bản ghi StatusModified khi xóa rồi tạo lại, nhận files=%+v changes=%+v", res.Files, res.Changes)
		}
	})
}
