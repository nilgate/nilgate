package gitdiff

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestChangedFilesSinceBase(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	run("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "0000_init.sql"), []byte("SELECT 1;"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", "0000_init.sql")
	run("commit", "-m", "initial")

	run("checkout", "-b", "feat/migration")
	if err := os.WriteFile(filepath.Join(dir, "0001_new.sql"), []byte("SELECT 2;"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", "0001_new.sql")
	run("commit", "-m", "add migration")

	// Also create an untracked local file.
	if err := os.WriteFile(filepath.Join(dir, "0002_untracked.sql"), []byte("SELECT 3;"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ChangedFiles(dir, "main")
	if err != nil {
		t.Fatalf("ChangedFiles failed: %v", err)
	}
	if res.Files["0000_init.sql"] {
		t.Errorf("unchanged base file 0000_init.sql should not be in diff")
	}
	if !res.Files["0001_new.sql"] {
		t.Errorf("committed PR file 0001_new.sql missing from diff: %+v", res.Files)
	}
	if !res.Files["0002_untracked.sql"] {
		t.Errorf("untracked local file 0002_untracked.sql missing from diff: %+v", res.Files)
	}
}
