package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPRAddsConfigWhenBaseHasNoneAndHigherPriorityOverride(t *testing.T) {
	t.Run("PR tự thêm nilgate.yaml khi main chưa có cấu hình khóa mặc định và sinh tamper", func(t *testing.T) {
		dir := t.TempDir()
		runGit(t, dir, "init", "-b", "main")
		if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("init\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, dir, "add", "README.md")
		runGit(t, dir, "commit", "-m", "khởi tạo kho không có cấu hình")
		baseSHA := runGit(t, dir, "rev-parse", "main^{commit}")

		prYAML := "version: \"0\"\ndefaultMode: blocking\ndiffScope:\n  enabled: false\ngroups:\n  db:\n    squawk:\n      enabled: false\n"
		if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(prYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		loaded, err := Load(dir, "", "main")
		if err != nil {
			t.Fatalf("Load thất bại: %v", err)
		}
		if loaded.Config.DefaultMode != ModeAdvisory || !loaded.Config.DiffScope.Enabled || !loaded.Config.Groups.DB.Squawk.Enabled {
			t.Fatalf("cấu hình từ PR bị rò rỉ vào chính sách mặc định: %+v", loaded.Config)
		}
		if loaded.BaseCommitSHA != baseSHA || loaded.PolicySource != "git:"+baseSHA {
			t.Fatalf("sai sha/source: sha=%s source=%s", loaded.BaseCommitSHA, loaded.PolicySource)
		}
		assertTamperFinding(t, loaded.TamperFinding, "nilgate.yaml")
	})

	t.Run("main dùng .nilgate.yaml nhưng PR thêm nilgate.yaml ưu tiên cao hơn vẫn khóa theo .nilgate.yaml", func(t *testing.T) {
		dir := t.TempDir()
		runGit(t, dir, "init", "-b", "main")
		if err := os.WriteFile(filepath.Join(dir, ".nilgate.yaml"), []byte(tc001BaseYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, dir, "add", ".nilgate.yaml")
		runGit(t, dir, "commit", "-m", "cấu hình .nilgate.yaml trên main")

		if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte("version: \"0\"\ndefaultMode: advisory\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(dir, "", "main")
		if err != nil {
			t.Fatalf("Load thất bại: %v", err)
		}
		if loaded.Config.EffectiveMode("NG-DB-DRZ-003") != ModeBlocking || loaded.ConfigPath != ".nilgate.yaml" {
			t.Fatalf("không khóa đúng tệp .nilgate.yaml từ base: path=%s", loaded.ConfigPath)
		}
		assertTamperFinding(t, loaded.TamperFinding, "nilgate.yaml")
	})
}

func TestWorkingTreeLangOnlyGroupsTamperAndBrokenYAML(t *testing.T) {
	t.Run("chỉ đổi lang và thứ tự khóa trong groups không sinh tamper finding", func(t *testing.T) {
		dir, baseSHA, wantDigest := setupMainPolicyRepo(t, tc001BaseYAML)
		langOnly := "version: \"0\"\nlang: vi\ndefaultMode: advisory\nrules:\n  NG-DB-DRZ-003:\n    mode: blocking\ngroups:\n  db:\n    squawk:\n      enabled: true\n"
		if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(langOnly), 0o600); err != nil {
			t.Fatal(err)
		}

		loaded, err := Load(dir, "", "main")
		if err != nil {
			t.Fatalf("Load thất bại: %v", err)
		}
		if loaded.Config.Lang != "vi" || loaded.TamperFinding != nil {
			t.Fatalf("chỉ đổi lang phải áp dụng vi và không sinh tamper: lang=%s tamper=%+v", loaded.Config.Lang, loaded.TamperFinding)
		}
		if loaded.BaseCommitSHA != baseSHA || loaded.PolicyDigest != wantDigest {
			t.Fatalf("sai sha/digest: sha=%s digest=%s", loaded.BaseCommitSHA, loaded.PolicyDigest)
		}
	})

	t.Run("PR sửa groups.db.squawk.enabled và đổi lang giữ lang mới nhưng khóa toàn bộ chính sách base", func(t *testing.T) {
		dir, _, _ := setupMainPolicyRepo(t, tc001BaseYAML)
		edited := strings.Replace(strings.Replace(tc001BaseYAML, "lang: en", "lang: vi", 1), "enabled: true", "enabled: false", 1)
		if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(edited), 0o600); err != nil {
			t.Fatal(err)
		}

		loaded, err := Load(dir, "", "main")
		if err != nil {
			t.Fatalf("Load thất bại: %v", err)
		}
		if loaded.Config.Lang != "vi" || !decodeTestDBGroup(t, loaded.Config).Squawk.Enabled {
			t.Fatalf("phải giữ lang=vi và khóa squawk.enabled=true từ base")
		}
		assertTamperFinding(t, loaded.TamperFinding, "nilgate.yaml")
	})
}

func TestBrokenYAMLOnWorkingTreeAndBaseAndSymlinkProtection(t *testing.T) {
	t.Run("YAML working tree hỏng không crash và không rò rỉ nội dung YAML vào TamperFinding", func(t *testing.T) {
		baseVI := strings.Replace(tc001BaseYAML, "lang: en", "lang: vi", 1)
		dir, _, _ := setupMainPolicyRepo(t, baseVI)
		if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte("version: [SECRET_YAML_TOKEN_999\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		loaded, err := Load(dir, "", "main")
		if err != nil {
			t.Fatalf("Load không được crash khi YAML working tree hỏng: %v", err)
		}
		if loaded.Config.Lang != "vi" || loaded.Config.EffectiveMode("NG-DB-DRZ-003") != ModeBlocking {
			t.Fatalf("không giữ nguyên lang và chính sách từ base: %+v", loaded.Config)
		}
		assertTamperFinding(t, loaded.TamperFinding, "nilgate.yaml")
		if strings.Contains(loaded.TamperFinding.Message, "SECRET_YAML_TOKEN_999") {
			t.Fatalf("rò rỉ nội dung YAML vào TamperFinding: %q", loaded.TamperFinding.Message)
		}
	})

	t.Run("YAML có trường lạ trên baseCommitSHA trả ERR_CONFIG_SCHEMA_INVALID", func(t *testing.T) {
		dir := t.TempDir()
		runGit(t, dir, "init", "-b", "main")
		if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte("version: \"0\"\nunknownField: 123\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, dir, "add", "nilgate.yaml")
		runGit(t, dir, "commit", "-m", "yaml lỗi schema trên main")

		_, err := Load(dir, "", "main")
		if err == nil || !strings.Contains(err.Error(), ErrConfigSchemaInvalid) {
			t.Fatalf("kỳ vọng %s, nhận: %v", ErrConfigSchemaInvalid, err)
		}
	})

	t.Run("symlink trên cây Git chuẩn bị từ chối khi chỉ định rõ và bỏ qua khi dò tự động", func(t *testing.T) {
		dir := t.TempDir()
		runGit(t, dir, "init", "-b", "main")
		if err := os.WriteFile(filepath.Join(dir, "target.yaml"), []byte("version: \"0\"\ndefaultMode: blocking\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("target.yaml", filepath.Join(dir, "nilgate.yaml")); err != nil {
			t.Fatal(err)
		}
		runGit(t, dir, "add", "target.yaml", "nilgate.yaml")
		runGit(t, dir, "commit", "-m", "thêm symlink nilgate.yaml")

		if _, err := Load(dir, "nilgate.yaml", "main"); err == nil || !strings.Contains(err.Error(), ErrConfigSchemaInvalid) {
			t.Fatalf("symlink chỉ định rõ phải trả %s, nhận: %v", ErrConfigSchemaInvalid, err)
		}
		loaded, err := Load(dir, "", "main")
		if err != nil {
			t.Fatalf("dò tự động gặp symlink phải bỏ qua an toàn, nhận lỗi: %v", err)
		}
		if loaded.Config.DefaultMode != ModeAdvisory {
			t.Fatalf("không được đọc nội dung qua symlink trên cây Git chuẩn")
		}
	})
}

func TestWorkingTreeSymlinkTamperAndSliceGroupsComparison(t *testing.T) {
	t.Run("working tree thay thế nilgate.yaml bằng symlink bị khóa theo base và sinh tamper", func(t *testing.T) {
		dir, _, _ := setupMainPolicyRepo(t, tc001BaseYAML)
		if err := os.Remove(filepath.Join(dir, "nilgate.yaml")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "other.yaml"), []byte("version: \"0\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("other.yaml", filepath.Join(dir, "nilgate.yaml")); err != nil {
			t.Fatal(err)
		}

		loaded, err := Load(dir, "", "main")
		if err != nil {
			t.Fatalf("Load thất bại: %v", err)
		}
		if loaded.Config.EffectiveMode("NG-DB-DRZ-003") != ModeBlocking {
			t.Fatalf("phải khóa chính sách từ baseSHA khi working tree đổi thành symlink")
		}
		assertTamperFinding(t, loaded.TamperFinding, "nilgate.yaml")
	})

	t.Run("thay đổi mảng trong groups.db bị phát hiện là giả mạo chính sách", func(t *testing.T) {
		base := "version: \"0\"\ngroups:\n  db:\n    rls:\n      exposedSchemas:\n        - public\n"
		dir, _, _ := setupMainPolicyRepo(t, base)
		edited := "version: \"0\"\ngroups:\n  db:\n    rls:\n      exposedSchemas:\n        - private\n"
		if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(edited), 0o600); err != nil {
			t.Fatal(err)
		}

		loaded, err := Load(dir, "", "main")
		if err != nil {
			t.Fatalf("Load thất bại: %v", err)
		}
		assertTamperFinding(t, loaded.TamperFinding, "nilgate.yaml")
	})
}
