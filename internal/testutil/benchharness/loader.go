package benchharness

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// SchemaVersionV010 là phiên bản lược đồ manifest corpus chuẩn của dlatch.
	SchemaVersionV010 = "0.1.0"
	// ProfileDrizzleV0 đánh dấu kho dùng drizzle-kit v0 (meta/_journal.json).
	ProfileDrizzleV0 = "drizzle-journal-v0"
	// ProfileDrizzleV1 đánh dấu kho dùng drizzle-kit v1 DAG (snapshot.json + prevIds).
	ProfileDrizzleV1 = "drizzle-dag-v1"
	maxManifestBytes = 4 << 20 // 4 MiB
)

// CorpusManifest biểu diễn tệp danh mục kho mã OSS benchmark kèm nhãn chuẩn.
type CorpusManifest struct {
	SchemaVersion string        `json:"schemaVersion"`
	Batch         string        `json:"batch"`
	Entries       []CorpusEntry `json:"entries"`
}

// CorpusEntry mô tả một kho mã PostgreSQL + Drizzle công khai trong tập benchmark.
type CorpusEntry struct {
	ID                string      `json:"id"`
	Repo              string      `json:"repo"`
	RepoURL           string      `json:"repoUrl"`
	CommitSHA         string      `json:"commitSha"`
	License           string      `json:"license"`
	ORMProfile        string      `json:"ormProfile"`
	MigrationsDir     string      `json:"migrationsDir"`
	MigrationCount    int         `json:"migrationCount"`
	RLSProfile        string      `json:"rlsProfile"`
	SyntheticInternal bool        `json:"syntheticInternal"`
	GroundTruth       GroundTruth `json:"groundTruth"`
}

// GroundTruth chứa kết quả kỳ vọng và các quy tắc vi phạm đã đối chiếu trên SQL thật.
type GroundTruth struct {
	ExpectedOutcome string         `json:"expectedOutcome"`
	ExpectedRules   []ExpectedRule `json:"expectedRules"`
	Notes           string         `json:"notes"`
}

// ExpectedRule mô tả một quy tắc chuẩn thuộc danh mục 04-sdd.md §3 được kỳ vọng phát hiện.
type ExpectedRule struct {
	RuleID   string `json:"ruleId"`
	File     string `json:"file"`
	MinCount int    `json:"minCount"`
	Note     string `json:"note"`
}

// ProfileStats tổng hợp phân bố hồ sơ ORM, kết quả kỳ vọng và hồ sơ RLS của tập corpus.
type ProfileStats struct {
	Total       int
	DrizzleV0   int
	DrizzleV1   int
	PassCount   int
	FailCount   int
	Incomplete  int
	RLSProfiles map[string]int
}

// LoadManifest đọc và xác thực toàn diện một tệp manifest benchmark corpus.
func LoadManifest(path string) (CorpusManifest, error) {
	raw, err := readRegularManifestFile(path)
	if err != nil {
		return CorpusManifest{}, err
	}
	if err := assertNoInternalOrPIIData(string(raw)); err != nil {
		return CorpusManifest{}, err
	}
	manifest, err := decodeStrictManifest(raw)
	if err != nil {
		return CorpusManifest{}, err
	}
	if err := assertDecodedManifestClean(manifest); err != nil {
		return CorpusManifest{}, err
	}
	if err := validateManifest(manifest); err != nil {
		return CorpusManifest{}, err
	}
	return manifest, nil
}

// LoadMultipleManifests nạp và gộp nhiều lô manifest, đồng thời chặn trùng lặp id/repo xuyên lô.
func LoadMultipleManifests(paths ...string) ([]CorpusEntry, error) {
	if len(paths) == 0 {
		return nil, errors.New("bắt buộc truyền ít nhất một tệp manifest")
	}
	seenIDs := make(map[string]struct{})
	seenRepos := make(map[string]struct{})
	var merged []CorpusEntry
	for _, p := range paths {
		m, err := LoadManifest(p)
		if err != nil {
			return nil, fmt.Errorf("nạp manifest %q thất bại: %w", p, err)
		}
		for _, entry := range m.Entries {
			if _, dup := seenIDs[entry.ID]; dup {
				return nil, fmt.Errorf("trùng id %q giữa các lô manifest", entry.ID)
			}
			repoKey := strings.ToLower(entry.Repo)
			if _, dup := seenRepos[repoKey]; dup {
				return nil, fmt.Errorf("trùng repo %q giữa các lô manifest", entry.Repo)
			}
			seenIDs[entry.ID] = struct{}{}
			seenRepos[repoKey] = struct{}{}
			merged = append(merged, entry)
		}
	}
	return merged, nil
}

// SummarizeProfiles thống kê phân bố hồ sơ ORM, kết quả và RLS của danh sách mục corpus.
func SummarizeProfiles(entries []CorpusEntry) ProfileStats {
	stats := ProfileStats{
		Total:       len(entries),
		RLSProfiles: make(map[string]int),
	}
	for _, e := range entries {
		switch e.ORMProfile {
		case ProfileDrizzleV0:
			stats.DrizzleV0++
		case ProfileDrizzleV1:
			stats.DrizzleV1++
		}
		switch e.GroundTruth.ExpectedOutcome {
		case "PASS":
			stats.PassCount++
		case "FAIL":
			stats.FailCount++
		case "INCOMPLETE":
			stats.Incomplete++
		}
		stats.RLSProfiles[e.RLSProfile]++
	}
	return stats
}

func readRegularManifestFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" || strings.ContainsRune(path, 0) {
		return nil, errors.New("đường dẫn manifest rỗng hoặc chứa ký tự NUL")
	}
	cleanPath := filepath.Clean(path)
	if err := verifyNoParentSymlink(filepath.Dir(cleanPath)); err != nil {
		return nil, err
	}
	info, err := os.Lstat(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("không kiểm tra được tệp manifest: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("từ chối tệp manifest là symlink hoặc không phải tệp thường")
	}
	root, err := os.OpenRoot(filepath.Dir(cleanPath))
	if err != nil {
		return nil, fmt.Errorf("không mở được thư mục chứa manifest: %w", err)
	}
	defer func() { _ = root.Close() }()

	f, err := root.Open(filepath.Base(cleanPath))
	if err != nil {
		return nil, fmt.Errorf("không đọc được tệp manifest: %w", err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("lỗi đọc nội dung manifest: %w", err)
	}
	if len(raw) > maxManifestBytes {
		return nil, fmt.Errorf("tệp manifest vượt giới hạn %d bytes", maxManifestBytes)
	}
	return raw, nil
}

func decodeStrictManifest(raw []byte) (CorpusManifest, error) {
	var manifest CorpusManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return CorpusManifest{}, fmt.Errorf("lỗi giải mã JSON manifest: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return CorpusManifest{}, errors.New("manifest chứa dữ liệu JSON thừa phía sau")
	}
	return manifest, nil
}
