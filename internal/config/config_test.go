package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAndPolicyDigestDeterminism(t *testing.T) {
	a, err := Parse([]byte(`
version: "0"
lang: en
defaultMode: advisory
rules:
  NG-DB-DRZ-002:
    mode: blocking
  NG-DB-DRZ-001:
    mode: blocking
`))
	if err != nil {
		t.Fatalf("Parse a failed: %v", err)
	}
	b, err := Parse([]byte(`
version: "0"
lang: vi
defaultMode: advisory
rules:
  NG-DB-DRZ-001:
    mode: blocking
  NG-DB-DRZ-002:
    mode: blocking
`))
	if err != nil {
		t.Fatalf("Parse b failed: %v", err)
	}
	if a.PolicyDigest() != b.PolicyDigest() {
		t.Fatalf("PolicyDigest should be deterministic & independent of rule order/lang: %s != %s", a.PolicyDigest(), b.PolicyDigest())
	}
	if !strings.HasPrefix(a.PolicyDigest(), "sha256:") {
		t.Fatalf("expected sha256 prefix, got %s", a.PolicyDigest())
	}
}

func TestLoadTrustedBasePolicyPreventsPRTampering(t *testing.T) {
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
	baseYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-DB-DRZ-002:\n    mode: blocking\n"
	if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(baseYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", "nilgate.yaml")
	run("commit", "-m", "base trusted policy")
	baseSHA := runGit(t, dir, "rev-parse", "main^{commit}")

	// PR chưa tin cậy cố tắt NG-DB-DRZ-002 trong thư mục làm việc.
	tamperedYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-DB-DRZ-002:\n    mode: off\n"
	if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(tamperedYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(dir, "nilgate.yaml", "main")
	if err != nil {
		t.Fatalf("Load with trustedBaseRef failed: %v", err)
	}
	if loaded.Config.EffectiveMode("NG-DB-DRZ-002") != ModeBlocking {
		t.Fatalf("PR tampered with blocking policy! Got mode=%s, want blocking", loaded.Config.EffectiveMode("NG-DB-DRZ-002"))
	}
	if loaded.BaseCommitSHA != baseSHA || loaded.PolicySource != "git:"+baseSHA {
		t.Fatalf("kỳ vọng BaseCommitSHA=%q PolicySource=%q, nhận sha=%q source=%q", baseSHA, "git:"+baseSHA, loaded.BaseCommitSHA, loaded.PolicySource)
	}
	if loaded.TamperFinding == nil || loaded.TamperFinding.RuleID != RulePolicyTamper {
		t.Fatalf("kỳ vọng TamperFinding NG-CORE-POL-001, nhận %+v", loaded.TamperFinding)
	}
}

func TestLoadWorkingTreeAndDefaultConfig(t *testing.T) {
	t.Run("không có tệp cấu hình và không có trustedBaseRef trả về mặc định", func(t *testing.T) {
		loaded, err := Load(t.TempDir(), "", "")
		if err != nil {
			t.Fatalf("Load mặc định thất bại: %v", err)
		}
		if loaded.PolicySource != "default" || loaded.Config.DefaultMode != ModeAdvisory {
			t.Fatalf("cấu hình mặc định không khớp: %+v", loaded)
		}
	})

	t.Run("nạp tệp cấu hình cục bộ hợp lệ và từ chối YAML sai lược đồ với ERR_CONFIG_SCHEMA_INVALID", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".nilgate.yaml"), []byte("version: \"0\"\ndefaultMode: blocking\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(dir, "", "")
		if err != nil {
			t.Fatalf("Load cục bộ thất bại: %v", err)
		}
		if loaded.PolicySource != "working-tree" || loaded.ConfigPath != ".nilgate.yaml" || loaded.Config.EffectiveMode("NG-DB-DRZ-001") != ModeBlocking {
			t.Fatalf("nạp cục bộ không đúng: %+v", loaded)
		}

		if err := os.WriteFile(filepath.Join(dir, ".nilgate.yaml"), []byte("version: \"99\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir, "", ""); err == nil || !strings.Contains(err.Error(), ErrConfigSchemaInvalid) {
			t.Fatalf("kỳ vọng %s khi YAML cục bộ sai phiên bản, nhận: %v", ErrConfigSchemaInvalid, err)
		}
	})
}

func TestParseRejectsMultiDocAndInvalidFields(t *testing.T) {
	t.Run("từ chối YAML đa tài liệu nối sau --- với ERR_CONFIG_SCHEMA_INVALID", func(t *testing.T) {
		multiDoc := "version: \"0\"\ndefaultMode: advisory\n---\ndefaultMode: blocking\n"
		_, err := Parse([]byte(multiDoc))
		if err == nil || !strings.Contains(err.Error(), ErrConfigSchemaInvalid) {
			t.Fatalf("kỳ vọng %s cho YAML đa tài liệu, nhận: %v", ErrConfigSchemaInvalid, err)
		}
	})

	t.Run("từ chối lang, defaultMode và rule mode không hợp lệ", func(t *testing.T) {
		cases := []string{
			"version: \"0\"\nlang: fr\n",
			"version: \"0\"\ndefaultMode: strict\n",
			"version: \"0\"\nrules:\n  \" \":\n    mode: blocking\n",
			"version: \"0\"\nrules:\n  NG-DB-DRZ-001:\n    mode: warn\n",
		}
		for _, raw := range cases {
			if _, err := Parse([]byte(raw)); err == nil {
				t.Fatalf("kỳ vọng lỗi xác thực cho đầu vào %q", raw)
			}
		}
	})
}

func TestWorkingTreeParentSymlinkOversizedAndMultiDocTamper(t *testing.T) {
	t.Run("symlink ở thư mục cha trong working tree bị phát hiện tamper dù tệp đích giống base", func(t *testing.T) {
		dir := t.TempDir()
		runGit(t, dir, "init", "-b", "main")
		if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "sub", "nilgate.yaml"), []byte(tc001BaseYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, dir, "add", "sub/nilgate.yaml")
		runGit(t, dir, "commit", "-m", "chính sách trong thư mục con")

		if err := os.MkdirAll(filepath.Join(dir, "other"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "other", "nilgate.yaml"), []byte(tc001BaseYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(filepath.Join(dir, "sub")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("other", filepath.Join(dir, "sub")); err != nil {
			t.Fatal(err)
		}

		loaded, err := Load(dir, "sub/nilgate.yaml", "main")
		if err != nil {
			t.Fatalf("Load thất bại: %v", err)
		}
		assertTamperFinding(t, loaded.TamperFinding, "sub/nilgate.yaml")
	})

	t.Run("tệp working tree vượt maxConfigBytes hoặc nối thêm --- đều sinh tamper và khóa base", func(t *testing.T) {
		dir, _, _ := setupMainPolicyRepo(t, tc001BaseYAML)
		oversized := make([]byte, maxConfigBytes+16)
		for i := range oversized {
			oversized[i] = 'a'
		}
		if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), oversized, 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(dir, "", "main")
		if err != nil {
			t.Fatalf("Load không được lỗi khi working tree vượt giới hạn dung lượng: %v", err)
		}
		assertTamperFinding(t, loaded.TamperFinding, "nilgate.yaml")

		multiDoc := tc001BaseYAML + "\n---\ndefaultMode: advisory\n"
		if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(multiDoc), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded2, err := Load(dir, "", "main")
		if err != nil {
			t.Fatalf("Load không được lỗi khi working tree nối YAML đa tài liệu: %v", err)
		}
		assertTamperFinding(t, loaded2.TamperFinding, "nilgate.yaml")
	})
}
