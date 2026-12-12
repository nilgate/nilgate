package benchharness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManifestFieldAndBR017Validation(t *testing.T) {
	t.Run("chặn lỗi cấu trúc, đường dẫn Windows C:/, ký tự điều khiển và quy tắc ngoài 04-sdd §3", func(t *testing.T) {
		assertManifestMutationsFail(t, structuralNegativeCases())
		assertManifestMutationsFail(t, ruleAndBR017NegativeCases())
	})

	t.Run("chặn chuỗi thoát Unicode JSON \\uXXXX vi phạm BR-017 nhưng không báo giả từ hợp lệ tangent/antonio", func(t *testing.T) {
		tmp := t.TempDir()
		baseRaw, err := os.ReadFile(writeFixtureManifest(t, tmp, "base.json", validTestManifest()))
		if err != nil {
			t.Fatalf("đọc fixture gốc thất bại: %v", err)
		}
		placeholder := "chỉ tạo bảng mới không khóa bảng hiện hữu"
		escapedPayloads := map[string]string{
			"unicode_famizi": `du lieu \u0066amizi noi bo`,
			"unicode_email":  `lien he admin\u0040corp.vn`,
			"unicode_cccd":   `ma 079095\u003012345`,
		}
		for name, payload := range escapedPayloads {
			tampered := strings.Replace(string(baseRaw), placeholder, payload, 1)
			p := filepath.Join(tmp, name+".json")
			_ = os.WriteFile(p, []byte(tampered), 0o600)
			if _, err := LoadManifest(p); err == nil {
				t.Fatalf("ca âm %s (Unicode escape BR-017) phải bị chặn, nhận nil", name)
			}
		}

		// Từ Tiếng Anh hợp lệ chứa chuỗi con "angen"/"toni" (tangent, antonio) không bị chặn nhầm.
		okManifest := validTestManifest()
		okManifest.Entries[0].Repo = "antonio/tangent-starter"
		okManifest.Entries[0].RepoURL = "https://github.com/antonio/tangent-starter"
		okManifest.Entries[0].GroundTruth.Notes = "kho tangent của tác giả antonio hoàn toàn sạch"
		okPath := writeFixtureManifest(t, tmp, "benign_words.json", okManifest)
		if _, err := LoadManifest(okPath); err != nil {
			t.Fatalf("từ hợp lệ tangent/antonio không được bị chặn nhầm bởi BR-017: %v", err)
		}
	})
}

func structuralNegativeCases() map[string]func(*CorpusManifest) {
	return map[string]func(*CorpusManifest){
		"sai_schema":     func(m *CorpusManifest) { m.SchemaVersion = "9.9.9" },
		"batch_rong":     func(m *CorpusManifest) { m.Batch = "" },
		"entries_rong":   func(m *CorpusManifest) { m.Entries = nil },
		"id_sai":         func(m *CorpusManifest) { m.Entries[0].ID = "BAD ID" },
		"repo_sai":       func(m *CorpusManifest) { m.Entries[0].Repo = "invalidrepo" },
		"sai_commit_sha": func(m *CorpusManifest) { m.Entries[0].CommitSHA = "not-a-40-hex-sha" },
		"license_cam":    func(m *CorpusManifest) { m.Entries[0].License = "NOASSERTION" },
		"orm_sai":        func(m *CorpusManifest) { m.Entries[0].ORMProfile = "prisma" },
		"rls_sai":        func(m *CorpusManifest) { m.Entries[0].RLSProfile = "strict" },
		"mig_count_0":    func(m *CorpusManifest) { m.Entries[0].MigrationCount = 0 },
		"repo_url_lech":  func(m *CorpusManifest) { m.Entries[0].RepoURL = "https://gitlab.com/acme/demo" },
		"dir_traversal":  func(m *CorpusManifest) { m.Entries[0].MigrationsDir = "../secret/migrations" },
		"dir_absolute":   func(m *CorpusManifest) { m.Entries[0].MigrationsDir = "/etc/migrations" },
		"dir_win_drive":  func(m *CorpusManifest) { m.Entries[0].MigrationsDir = "C:/Windows/System32" },
		"dir_win_rel":    func(m *CorpusManifest) { m.Entries[0].MigrationsDir = "C:drizzle" },
		"dir_ctrl_char":  func(m *CorpusManifest) { m.Entries[0].MigrationsDir = "drizzle\n/sub" },
		"dir_trim_space": func(m *CorpusManifest) { m.Entries[0].MigrationsDir = " drizzle " },
		"outcome_sai":    func(m *CorpusManifest) { m.Entries[0].GroundTruth.ExpectedOutcome = "WARN" },
		"notes_rong":     func(m *CorpusManifest) { m.Entries[0].GroundTruth.Notes = "" },
	}
}

func ruleAndBR017NegativeCases() map[string]func(*CorpusManifest) {
	return map[string]func(*CorpusManifest){
		"rule_ngoai_sdd": func(m *CorpusManifest) {
			m.Entries[0].GroundTruth.ExpectedOutcome = "FAIL"
			m.Entries[0].GroundTruth.ExpectedRules = []ExpectedRule{{RuleID: "NG-DB-FAKE-999", File: "0001.sql", MinCount: 1, Note: "fake"}}
		},
		"rule_file_win": func(m *CorpusManifest) {
			m.Entries[0].GroundTruth.ExpectedOutcome = "FAIL"
			m.Entries[0].GroundTruth.ExpectedRules = []ExpectedRule{{RuleID: "NG-DB-SQK-R01", File: "C:/evil.sql", MinCount: 1, Note: "x"}}
		},
		"rule_min_0": func(m *CorpusManifest) {
			m.Entries[0].GroundTruth.ExpectedOutcome = "FAIL"
			m.Entries[0].GroundTruth.ExpectedRules = []ExpectedRule{{RuleID: "NG-DB-SQK-R01", File: "0001.sql", MinCount: 0, Note: "x"}}
		},
		"rule_note_rong": func(m *CorpusManifest) {
			m.Entries[0].GroundTruth.ExpectedOutcome = "FAIL"
			m.Entries[0].GroundTruth.ExpectedRules = []ExpectedRule{{RuleID: "NG-DB-SQK-R01", File: "0001.sql", MinCount: 1, Note: ""}}
		},
		"pass_co_rule": func(m *CorpusManifest) {
			m.Entries[0].GroundTruth.ExpectedOutcome = "PASS"
			m.Entries[0].GroundTruth.ExpectedRules = []ExpectedRule{{RuleID: "NG-DB-SQK-R01", File: "0001.sql", MinCount: 1, Note: "x"}}
		},
		"fail_rong_rule": func(m *CorpusManifest) {
			m.Entries[0].GroundTruth.ExpectedOutcome = "FAIL"
			m.Entries[0].GroundTruth.ExpectedRules = nil
		},
		"br017_ten_noi_bo": func(m *CorpusManifest) { m.Entries[0].GroundTruth.Notes = "du lieu tu famizi noi bo" },
		"br017_email_that": func(m *CorpusManifest) { m.Entries[0].GroundTruth.Notes = "lien he admin@example.com" },
		"br017_dsn_that":   func(m *CorpusManifest) { m.Entries[0].GroundTruth.Notes = "postgres://u:p@db.internal:5432/app" },
		"trung_id_noi_lo": func(m *CorpusManifest) {
			dup := m.Entries[0]
			dup.Repo, dup.RepoURL = "acme/other", "https://github.com/acme/other"
			m.Entries = append(m.Entries, dup)
		},
		"trung_repo_noi_lo": func(m *CorpusManifest) {
			dup := m.Entries[0]
			dup.ID = "oss-p1-02"
			m.Entries = append(m.Entries, dup)
		},
	}
}

func assertManifestMutationsFail(t *testing.T, cases map[string]func(*CorpusManifest)) {
	t.Helper()
	tmp := t.TempDir()
	for name, mutate := range cases {
		m := validTestManifest()
		mutate(&m)
		if _, err := LoadManifest(writeFixtureManifest(t, tmp, name+".json", m)); err == nil {
			t.Fatalf("ca âm %s phải trả lỗi, nhận nil", name)
		}
	}
}
