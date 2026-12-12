package benchharness

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoadPart1ManifestContract(t *testing.T) {
	manifestPath := filepath.Join("..", "..", "..", "testdata", "benchmark", "corpus_manifest_part1.json")
	t.Run("nạp thật corpus_manifest_part1.json đủ 25 kho OSS, có cả v0 & v1, đa dạng PASS/FAIL và sạch BR-017", func(t *testing.T) {
		m, err := LoadManifest(manifestPath)
		if err != nil {
			t.Fatalf("LoadManifest thất bại trên corpus_manifest_part1.json: %v", err)
		}
		if m.SchemaVersion != SchemaVersionV010 || m.Batch != "part1" {
			t.Fatalf("sai schemaVersion/batch: %q/%q", m.SchemaVersion, m.Batch)
		}
		if len(m.Entries) != 25 {
			t.Fatalf("lô part1 phải có đúng 25 kho OSS, nhận %d", len(m.Entries))
		}
		for _, entry := range m.Entries {
			if entry.SyntheticInternal {
				t.Fatalf("mục %s trong part1 phải là kho OSS công khai (syntheticInternal=false)", entry.ID)
			}
		}
		stats := SummarizeProfiles(m.Entries)
		if stats.Total != 25 || stats.DrizzleV0 < 14 || stats.DrizzleV1 < 7 {
			t.Fatalf("phân bố v0/v1 chưa đạt yêu cầu: %+v", stats)
		}
		if stats.PassCount < 3 || stats.FailCount < 15 {
			t.Fatalf("nhãn ground truth phải đa dạng cả PASS (>=3) và FAIL (>=15): %+v", stats)
		}
	})
}

func TestLoadManifestFileGuards(t *testing.T) {
	t.Run("chặn đường dẫn rỗng/NUL, symlink tệp đích, symlink thư mục cha, JSON thừa, trường lạ và vượt 4 MiB", func(t *testing.T) {
		tmp := t.TempDir()
		validPath := writeFixtureManifest(t, tmp, "valid.json", validTestManifest())

		if _, err := LoadManifest(""); err == nil {
			t.Fatalf("đường dẫn rỗng phải trả lỗi")
		}
		if _, err := LoadManifest("bad\x00path.json"); err == nil {
			t.Fatalf("đường dẫn chứa NUL phải trả lỗi")
		}
		if runtime.GOOS != "windows" {
			assertSymlinkManifestGuards(t, tmp, validPath)
		}
		unknownField := filepath.Join(tmp, "unknown.json")
		_ = os.WriteFile(unknownField, []byte(`{"schemaVersion":"0.1.0","batch":"x","extra":1,"entries":[]}`), 0o600)
		if _, err := LoadManifest(unknownField); err == nil {
			t.Fatalf("JSON chứa trường lạ phải bị từ chối bởi DisallowUnknownFields")
		}
		rawValid, _ := os.ReadFile(validPath)
		trailing := filepath.Join(tmp, "trailing.json")
		_ = os.WriteFile(trailing, append(rawValid, []byte(` {"extra":true}`)...), 0o600)
		if _, err := LoadManifest(trailing); err == nil {
			t.Fatalf("JSON chứa token thừa phía sau phải bị từ chối")
		}
		oversized := filepath.Join(tmp, "oversized.json")
		_ = os.WriteFile(oversized, make([]byte, maxManifestBytes+16), 0o600)
		if _, err := LoadManifest(oversized); err == nil {
			t.Fatalf("tệp manifest lớn hơn 4 MiB phải bị từ chối")
		}
		if _, err := LoadMultipleManifests(); err == nil {
			t.Fatalf("LoadMultipleManifests rỗng phải trả lỗi")
		}
	})
}

func assertSymlinkManifestGuards(t *testing.T, tmp, validPath string) {
	t.Helper()
	symFile := filepath.Join(tmp, "sym.json")
	if err := os.Symlink(validPath, symFile); err != nil {
		t.Fatalf("tạo symlink tệp thất bại: %v", err)
	}
	if _, err := LoadManifest(symFile); err == nil {
		t.Fatalf("tệp manifest là symlink phải bị từ chối")
	}
	realDir := filepath.Join(tmp, "real_dir")
	_ = os.MkdirAll(filepath.Join(realDir, "sub"), 0o750)
	_ = writeFixtureManifest(t, realDir, "m.json", validTestManifest())
	_ = writeFixtureManifest(t, filepath.Join(realDir, "sub"), "m.json", validTestManifest())

	linkDir := filepath.Join(tmp, "link_dir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("tạo symlink thư mục thất bại: %v", err)
	}
	if _, err := LoadManifest(filepath.Join(linkDir, "m.json")); err == nil {
		t.Fatalf("manifest nằm trong thư mục cha trực tiếp là symlink phải bị từ chối")
	}
	if _, err := LoadManifest(filepath.Join(linkDir, "sub", "m.json")); err == nil {
		t.Fatalf("manifest đi qua symlink trung gian phải bị từ chối")
	}
}

func TestLoadMultipleManifestsAndSummarize(t *testing.T) {
	t.Run("gộp 2 lô hợp lệ (gồm cả INCOMPLETE) và chặn trùng id hoặc repo xuyên lô", func(t *testing.T) {
		tmp := t.TempDir()
		m1 := validTestManifest()
		m2 := validTestManifest()
		m2.Batch = "part2"
		m2.Entries[0].ID = "oss-p2-01"
		m2.Entries[0].Repo = "acme/drizzle-v1-demo"
		m2.Entries[0].RepoURL = "https://github.com/acme/drizzle-v1-demo"
		m2.Entries[0].ORMProfile = ProfileDrizzleV1
		m2.Entries[0].RLSProfile = "on"
		m2.Entries[0].GroundTruth = GroundTruth{
			ExpectedOutcome: "FAIL",
			ExpectedRules:   []ExpectedRule{{RuleID: "NG-DB-RLS-001", File: "20260101_init/migration.sql", MinCount: 1, Note: "thiếu RLS"}},
			Notes:           "kho v1 bật RLS",
		}
		p1 := writeFixtureManifest(t, tmp, "p1.json", m1)
		p2 := writeFixtureManifest(t, tmp, "p2.json", m2)

		merged, err := LoadMultipleManifests(p1, p2)
		if err != nil {
			t.Fatalf("LoadMultipleManifests hợp lệ thất bại: %v", err)
		}
		stats := SummarizeProfiles(merged)
		if stats.Total != 2 || stats.DrizzleV0 != 1 || stats.DrizzleV1 != 1 || stats.PassCount != 1 || stats.FailCount != 1 || stats.RLSProfiles["on"] != 1 {
			t.Fatalf("SummarizeProfiles sai số liệu: %+v", stats)
		}

		dupID := m2
		dupID.Entries = []CorpusEntry{m2.Entries[0]}
		dupID.Entries[0].ID = m1.Entries[0].ID
		if _, err := LoadMultipleManifests(p1, writeFixtureManifest(t, tmp, "dup_id.json", dupID)); err == nil {
			t.Fatalf("trùng id xuyên lô phải trả lỗi")
		}
		dupRepo := m2
		dupRepo.Entries = []CorpusEntry{m2.Entries[0]}
		dupRepo.Entries[0].Repo, dupRepo.Entries[0].RepoURL = m1.Entries[0].Repo, m1.Entries[0].RepoURL
		if _, err := LoadMultipleManifests(p1, writeFixtureManifest(t, tmp, "dup_repo.json", dupRepo)); err == nil {
			t.Fatalf("trùng repo xuyên lô phải trả lỗi")
		}
	})
}

func validTestManifest() CorpusManifest {
	return CorpusManifest{
		SchemaVersion: SchemaVersionV010,
		Batch:         "part1",
		Entries: []CorpusEntry{
			{
				ID:                "oss-p1-01",
				Repo:              "acme/drizzle-v0-demo",
				RepoURL:           "https://github.com/acme/drizzle-v0-demo",
				CommitSHA:         strings.Repeat("a", 40),
				License:           "MIT",
				ORMProfile:        ProfileDrizzleV0,
				MigrationsDir:     "drizzle",
				MigrationCount:    2,
				RLSProfile:        "off",
				SyntheticInternal: false,
				GroundTruth: GroundTruth{
					ExpectedOutcome: "PASS",
					ExpectedRules:   []ExpectedRule{},
					Notes:           "chỉ tạo bảng mới không khóa bảng hiện hữu",
				},
			},
		},
	}
}

func writeFixtureManifest(t *testing.T, dir, name string, m CorpusManifest) string {
	t.Helper()
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("marshal fixture %s: %v", name, err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatalf("ghi fixture %s: %v", name, err)
	}
	return p
}
