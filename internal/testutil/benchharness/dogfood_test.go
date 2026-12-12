package benchharness

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFullCorpusPart1AndPart2Contract(t *testing.T) {
	p1 := filepath.Join("..", "..", "..", "testdata", "benchmark", "corpus_manifest_part1.json")
	p2 := filepath.Join("..", "..", "..", "testdata", "benchmark", "corpus_manifest_part2.json")

	t.Run("gộp part1 (25) + part2 (20) đạt đúng 45 kho OSS duy nhất, đủ v0/v1, PASS/FAIL và sạch BR-017", func(t *testing.T) {
		entries, err := LoadMultipleManifests(p1, p2)
		if err != nil {
			t.Fatalf("LoadMultipleManifests(part1, part2) thất bại: %v", err)
		}
		if len(entries) != 45 {
			t.Fatalf("tổng part1 + part2 phải đúng 45 kho (>= 40), nhận %d", len(entries))
		}
		for _, e := range entries {
			if e.SyntheticInternal {
				t.Fatalf("kho OSS %s không được đánh dấu syntheticInternal=true", e.ID)
			}
		}
		stats := SummarizeProfiles(entries)
		if stats.Total != 45 || stats.DrizzleV0 < 26 || stats.DrizzleV1 < 15 {
			t.Fatalf("phân bố v0/v1 toàn tập 45 kho chưa đạt: %+v", stats)
		}
		if stats.PassCount < 8 || stats.FailCount < 30 {
			t.Fatalf("phân bố PASS/FAIL toàn tập 45 kho chưa đa dạng: %+v", stats)
		}
	})
}

func TestLoadDogfoodScenariosContract(t *testing.T) {
	suitePath := filepath.Join("..", "..", "..", "testdata", "benchmark", "synthetic_dogfood_scenarios.json")

	t.Run("nạp thật synthetic_dogfood_scenarios.json đủ 8 kịch bản tổng hợp dogfood sạch BR-017", func(t *testing.T) {
		suite, err := LoadDogfoodScenarios(suitePath)
		if err != nil {
			t.Fatalf("LoadDogfoodScenarios thất bại: %v", err)
		}
		if suite.SchemaVersion != SchemaVersionV010 || len(suite.Scenarios) != 8 {
			t.Fatalf("bộ kịch bản dogfood phải có schema 0.1.0 và đúng 8 kịch bản, nhận %q / %d", suite.SchemaVersion, len(suite.Scenarios))
		}
		seenIDs := map[string]bool{}
		for _, sc := range suite.Scenarios {
			if !sc.SyntheticInternal {
				t.Fatalf("kịch bản %s bắt buộc syntheticInternal=true", sc.ID)
			}
			seenIDs[sc.ID] = true
		}
		for _, want := range []string{"dogfood-01", "dogfood-02", "dogfood-03", "dogfood-04", "dogfood-05", "dogfood-06", "dogfood-07", "dogfood-08"} {
			if !seenIDs[want] {
				t.Fatalf("thiếu kịch bản bắt buộc %s", want)
			}
		}
	})

	t.Run("chặn ca âm: symlink, Unicode escape BR-017, syntheticInternal=false, ruleId lạ và đường dẫn xấu", func(t *testing.T) {
		runDogfoodNegativeCases(t)
	})
}

func runDogfoodNegativeCases(t *testing.T) {
	t.Helper()
	tmp := t.TempDir()
	valid := validDogfoodSuite()
	validPath := writeDogfoodFixture(t, tmp, "valid.json", valid)

	if runtime.GOOS != "windows" {
		sym := filepath.Join(tmp, "sym.json")
		_ = os.Symlink(validPath, sym)
		if _, err := LoadDogfoodScenarios(sym); err == nil {
			t.Fatalf("symlink kịch bản dogfood phải bị từ chối")
		}
	}
	raw, _ := os.ReadFile(validPath)
	tampered := strings.Replace(string(raw), "mô phỏng sạch", `du lieu \u0066amizi noi bo`, 1)
	escPath := filepath.Join(tmp, "esc.json")
	_ = os.WriteFile(escPath, []byte(tampered), 0o600)
	if _, err := LoadDogfoodScenarios(escPath); err == nil {
		t.Fatalf("Unicode escape \\u0066amizi trong kịch bản dogfood phải bị chặn bởi BR-017")
	}

	muts := map[string]func(*DogfoodSuite){
		"synthetic_false": func(s *DogfoodSuite) { s.Scenarios[0].SyntheticInternal = false },
		"rule_la": func(s *DogfoodSuite) {
			s.Scenarios[0].ExpectedOutcome = "FAIL"
			s.Scenarios[0].ExpectedExitCode = 1
			s.Scenarios[0].ExpectedRules = []ExpectedRule{{RuleID: "NG-DB-FAKE-001", File: "drizzle/0001.sql", MinCount: 1, Note: "x"}}
		},
		"file_win_drive": func(s *DogfoodSuite) { s.Scenarios[0].MigrationFile = "C:/evil/0001.sql" },
		"exit_code_sai":  func(s *DogfoodSuite) { s.Scenarios[0].ExpectedExitCode = 9 },
		"trung_id":       func(s *DogfoodSuite) { s.Scenarios = append(s.Scenarios, s.Scenarios[0]) },
		"unknown_field":  nil,
	}
	for name, fn := range muts {
		if fn == nil {
			p := filepath.Join(tmp, name+".json")
			_ = os.WriteFile(p, []byte(`{"schemaVersion":"0.1.0","extra":1,"scenarios":[]}`), 0o600)
			if _, err := LoadDogfoodScenarios(p); err == nil {
				t.Fatalf("ca âm %s phải trả lỗi", name)
			}
			continue
		}
		s := validDogfoodSuite()
		fn(&s)
		if _, err := LoadDogfoodScenarios(writeDogfoodFixture(t, tmp, name+".json", s)); err == nil {
			t.Fatalf("ca âm %s phải trả lỗi", name)
		}
	}
}

func validDogfoodSuite() DogfoodSuite {
	return DogfoodSuite{
		SchemaVersion: SchemaVersionV010,
		Scenarios: []DogfoodScenario{
			{
				ID:                "dogfood-07",
				Name:              "tạo bảng mới sạch có lock_timeout",
				ORMProfile:        ProfileDrizzleV0,
				MigrationFile:     "drizzle/0001_clean.sql",
				BaseSQL:           "",
				HeadSQL:           "SET lock_timeout = '2s';\nCREATE TABLE demo_items (id uuid PRIMARY KEY);",
				SyntheticInternal: true,
				ExpectedOutcome:   "PASS",
				ExpectedExitCode:  0,
				ExpectedRules:     []ExpectedRule{},
				Notes:             "mô phỏng sạch hoàn toàn theo BR-017",
			},
		},
	}
}

func writeDogfoodFixture(t *testing.T, dir, name string, s DogfoodSuite) string {
	t.Helper()
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		t.Fatalf("marshal dogfood fixture: %v", err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatalf("ghi dogfood fixture: %v", err)
	}
	return p
}

func loadDogfoodScenarioByID(t *testing.T, id string) DogfoodScenario {
	t.Helper()
	suitePath := filepath.Join("..", "..", "..", "testdata", "benchmark", "synthetic_dogfood_scenarios.json")
	suite, err := LoadDogfoodScenarios(suitePath)
	if err != nil {
		t.Fatalf("nạp kịch bản dogfood thất bại: %v", err)
	}
	for _, sc := range suite.Scenarios {
		if sc.ID == id {
			return sc
		}
	}
	t.Fatalf("thiếu kịch bản %s trong synthetic_dogfood_scenarios.json", id)
	return DogfoodScenario{}
}
