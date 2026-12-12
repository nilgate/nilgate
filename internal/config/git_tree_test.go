package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/report"
)

const tc001BaseYAML = `version: "0"
lang: en
defaultMode: advisory
rules:
  NG-DB-DRZ-003:
    mode: blocking
groups:
  db:
    squawk:
      enabled: true
`

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=tester",
		"GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=tester",
		"GIT_COMMITTER_EMAIL=tester@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v thất bại: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func setupMainPolicyRepo(t *testing.T, baseYAML string) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(baseYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "add", "nilgate.yaml")
	runGit(t, dir, "commit", "-m", "chính sách chuẩn trên nhánh main")
	baseSHA := runGit(t, dir, "rev-parse", "main^{commit}")
	baseCfg, err := Parse([]byte(baseYAML))
	if err != nil {
		t.Fatalf("phân tích baseYAML thất bại: %v", err)
	}
	return dir, baseSHA, baseCfg.PolicyDigest()
}

func decodeTestDBGroup(t *testing.T, cfg Config) DBPolicy {
	t.Helper()
	return cfg.Groups.DB
}

func assertTamperFinding(t *testing.T, f *report.Finding, wantFile string) {
	t.Helper()
	if f == nil {
		t.Fatalf("kỳ vọng TamperFinding NG-CORE-POL-001 nhưng nhận nil")
	}
	if f.RuleID != RulePolicyTamper || f.Group != "core" || f.Severity != report.SeverityInfo || f.Mode != string(ModeAdvisory) {
		t.Fatalf("siêu dữ liệu TamperFinding không đúng: %+v", f)
	}
	if f.Location.File != wantFile || f.DocsURL != PolicyTamperDocsURL || f.Message == "" {
		t.Fatalf("location/docsUrl/message của TamperFinding không đúng: %+v", f)
	}
}

func TestTC001PRDeletesConfigLocksBasePolicy(t *testing.T) {
	t.Run("PR xóa nilgate.yaml vẫn khóa chính sách từ baseSHA và sinh NG-CORE-POL-001", func(t *testing.T) {
		dir, baseSHA, wantDigest := setupMainPolicyRepo(t, tc001BaseYAML)
		if err := os.Remove(filepath.Join(dir, "nilgate.yaml")); err != nil {
			t.Fatal(err)
		}

		loaded, err := Load(dir, "", "main")
		if err != nil {
			t.Fatalf("Load thất bại khi PR xóa nilgate.yaml: %v", err)
		}
		if loaded.Config.EffectiveMode("NG-DB-DRZ-003") != ModeBlocking || !decodeTestDBGroup(t, loaded.Config).Squawk.Enabled {
			t.Fatalf("không khóa đúng chính sách từ baseSHA: %+v", loaded.Config)
		}
		if loaded.BaseCommitSHA != baseSHA || loaded.PolicySource != "git:"+baseSHA || loaded.PolicyDigest != wantDigest {
			t.Fatalf("sai sha/source/digest: sha=%s source=%s digest=%s", loaded.BaseCommitSHA, loaded.PolicySource, loaded.PolicyDigest)
		}
		assertTamperFinding(t, loaded.TamperFinding, "nilgate.yaml")
	})
}

func TestTC001PRReplacesWithDotNilgateLocksBasePolicy(t *testing.T) {
	t.Run("PR xóa nilgate.yaml và thêm .nilgate.yaml hạ advisory và tắt squawk", func(t *testing.T) {
		dir, baseSHA, wantDigest := setupMainPolicyRepo(t, tc001BaseYAML)
		if err := os.Remove(filepath.Join(dir, "nilgate.yaml")); err != nil {
			t.Fatal(err)
		}
		tampered := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-DB-DRZ-003:\n    mode: advisory\ngroups:\n  db:\n    squawk:\n      enabled: false\n"
		if err := os.WriteFile(filepath.Join(dir, ".nilgate.yaml"), []byte(tampered), 0o600); err != nil {
			t.Fatal(err)
		}

		loaded, err := Load(dir, "", "main")
		if err != nil {
			t.Fatalf("Load thất bại: %v", err)
		}
		if loaded.Config.EffectiveMode("NG-DB-DRZ-003") != ModeBlocking || !decodeTestDBGroup(t, loaded.Config).Squawk.Enabled {
			t.Fatalf("PR đã làm lệch chính sách từ baseSHA")
		}
		if loaded.BaseCommitSHA != baseSHA || loaded.PolicyDigest != wantDigest || loaded.PolicySource != "git:"+baseSHA {
			t.Fatalf("sai sha/digest/source: sha=%s digest=%s source=%s", loaded.BaseCommitSHA, loaded.PolicyDigest, loaded.PolicySource)
		}
		assertTamperFinding(t, loaded.TamperFinding, ".nilgate.yaml")
	})
}

func TestTC002UnresolvableBaseAndShallowClone(t *testing.T) {
	t.Run("tham chiếu không tồn tại origin/missing-branch trả ERR_POLICY_BASE_UNRESOLVABLE", func(t *testing.T) {
		dir := t.TempDir()
		runGit(t, dir, "init", "-b", "main")
		if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, dir, "add", "README.md")
		runGit(t, dir, "commit", "-m", "commit đầu")

		_, err := Load(dir, "", "origin/missing-branch")
		if err == nil || !strings.Contains(err.Error(), ErrPolicyBaseUnresolvable) {
			t.Fatalf("kỳ vọng lỗi %s, nhận: %v", ErrPolicyBaseUnresolvable, err)
		}
	})

	t.Run("shallow clone thiếu commit nhánh chuẩn trả ERR_POLICY_BASE_UNRESOLVABLE", func(t *testing.T) {
		origin := t.TempDir()
		runGit(t, origin, "init", "-b", "main")
		if err := os.WriteFile(filepath.Join(origin, "nilgate.yaml"), []byte(tc001BaseYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, origin, "add", "nilgate.yaml")
		runGit(t, origin, "commit", "-m", "base main")
		missingSHA := runGit(t, origin, "rev-parse", "main^{commit}")

		runGit(t, origin, "checkout", "-b", "pr")
		if err := os.WriteFile(filepath.Join(origin, "a.sql"), []byte("SELECT 1;\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, origin, "add", "a.sql")
		runGit(t, origin, "commit", "-m", "pr commit")

		shallow := filepath.Join(t.TempDir(), "shallow")
		runGit(t, t.TempDir(), "clone", "--depth", "1", "--branch", "pr", "file://"+origin, shallow)

		_, err := Load(shallow, "", missingSHA)
		if err == nil || !strings.Contains(err.Error(), ErrPolicyBaseUnresolvable) {
			t.Fatalf("kỳ vọng %s với shallow clone thiếu commit, nhận: %v", ErrPolicyBaseUnresolvable, err)
		}
	})
}

func TestTC002OptionInjectionAndUnsafeExplicitPath(t *testing.T) {
	t.Run("tham chiếu bắt đầu bằng dấu gạch ngang bị chặn với ERR_POLICY_BASE_UNRESOLVABLE", func(t *testing.T) {
		dir, _, _ := setupMainPolicyRepo(t, tc001BaseYAML)
		_, err := Load(dir, "", "--help")
		if err == nil || !strings.Contains(err.Error(), ErrPolicyBaseUnresolvable) {
			t.Fatalf("kỳ vọng chặn option injection bằng %s, nhận: %v", ErrPolicyBaseUnresolvable, err)
		}
	})

	t.Run("explicitConfigPath thoát khỏi gốc kho mã trả ERR_CONFIG_SCHEMA_INVALID", func(t *testing.T) {
		dir, _, _ := setupMainPolicyRepo(t, tc001BaseYAML)
		for _, badPath := range []string{"../nilgate.yaml", "sub/../../nilgate.yaml", filepath.Join(dir, "nilgate.yaml")} {
			_, err := Load(dir, badPath, "main")
			if err == nil || !strings.Contains(err.Error(), ErrConfigSchemaInvalid) {
				t.Fatalf("path %q phải trả %s, nhận: %v", badPath, ErrConfigSchemaInvalid, err)
			}
		}
	})
}

func TestGitTreeParentSymlinkAndLiteralPathspec(t *testing.T) {
	t.Run("symlink ở thư mục cha trên baseSHA bị từ chối với ERR_CONFIG_SCHEMA_INVALID", func(t *testing.T) {
		dir := t.TempDir()
		runGit(t, dir, "init", "-b", "main")
		if err := os.MkdirAll(filepath.Join(dir, "real"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "real", "nilgate.yaml"), []byte(tc001BaseYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real", filepath.Join(dir, "symdir")); err != nil {
			t.Fatal(err)
		}
		runGit(t, dir, "add", "real/nilgate.yaml", "symdir")
		runGit(t, dir, "commit", "-m", "thêm symlink thư mục cha trên main")

		_, err := Load(dir, "symdir/nilgate.yaml", "main")
		if err == nil || !strings.Contains(err.Error(), ErrConfigSchemaInvalid) {
			t.Fatalf("kỳ vọng %s khi thư mục cha trên baseSHA là symlink, nhận: %v", ErrConfigSchemaInvalid, err)
		}
	})

	t.Run("pathspec magic như :^nilgate.yaml không gây lỗi ERR_POLICY_BASE_UNRESOLVABLE", func(t *testing.T) {
		dir, baseSHA, _ := setupMainPolicyRepo(t, tc001BaseYAML)
		loaded, err := Load(dir, ":^nilgate.yaml", "main")
		if err != nil {
			t.Fatalf("pathspec magic phải được xử lý như tên tệp thuần, nhận lỗi: %v", err)
		}
		if loaded.BaseCommitSHA != baseSHA || loaded.Config.DefaultMode != ModeAdvisory {
			t.Fatalf("kết quả không đúng khi đường dẫn chỉ định không tồn tại trên base: %+v", loaded)
		}
	})

	t.Run("ReadTreeBlob đọc đúng blob thường và từ chối SHA/path không hợp lệ", func(t *testing.T) {
		dir, baseSHA, _ := setupMainPolicyRepo(t, tc001BaseYAML)
		raw, found, err := ReadTreeBlob(dir, baseSHA, "nilgate.yaml")
		if err != nil || !found || len(raw) == 0 {
			t.Fatalf("ReadTreeBlob phải đọc được nilgate.yaml: err=%v found=%v", err, found)
		}
		if _, _, err := ReadTreeBlob(dir, "not-a-sha", "nilgate.yaml"); err == nil || !strings.Contains(err.Error(), ErrPolicyBaseUnresolvable) {
			t.Fatalf("ReadTreeBlob phải từ chối SHA sai với %s, nhận: %v", ErrPolicyBaseUnresolvable, err)
		}
		if _, _, err := ReadTreeBlob(dir, baseSHA, "../nilgate.yaml"); err == nil || !strings.Contains(err.Error(), ErrConfigSchemaInvalid) {
			t.Fatalf("ReadTreeBlob phải từ chối path thoát kho với %s, nhận: %v", ErrConfigSchemaInvalid, err)
		}
	})
}
