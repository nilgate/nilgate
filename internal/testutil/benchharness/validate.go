package benchharness

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/nilgate/nilgate/internal/redact"
)

var (
	commitSHAPattern   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	repoSlugPattern    = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	entryIDPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)
	bannedBR017Pattern = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:famizi|angen|toni|homelab|trinhquocthinh)(?:$|[^a-z0-9])`)
	allowedLicenses    = map[string]struct{}{
		"MIT": {}, "Apache-2.0": {}, "ISC": {}, "BSD-2-Clause": {}, "BSD-3-Clause": {},
		"MPL-2.0": {}, "GPL-3.0": {}, "AGPL-3.0": {}, "LGPL-3.0": {},
		"Unlicense": {}, "0BSD": {}, "CC0-1.0": {},
	}
	allowedStage1Rules = buildAllowedStage1Rules()
)

func buildAllowedStage1Rules() map[string]struct{} {
	rules := map[string]struct{}{
		"NG-CORE-POL-001": {}, "NG-CORE-SUP-001": {}, "NG-DB-PARSE-001": {},
		"NG-DB-DRZ-001": {}, "NG-DB-DRZ-002": {}, "NG-DB-DRZ-003": {}, "NG-DB-DRZ-004": {}, "NG-DB-DRZ-005": {},
		"NG-DB-RLS-001": {}, "NG-DB-RLS-002": {}, "NG-DB-RLS-003": {},
	}
	for i := 1; i <= 16; i++ {
		rules[fmt.Sprintf("NG-DB-SQK-R%02d", i)] = struct{}{}
	}
	for i := 1; i <= 10; i++ {
		rules[fmt.Sprintf("NG-DB-SQK-L%02d", i)] = struct{}{}
	}
	return rules
}

func validateManifest(m CorpusManifest) error {
	if m.SchemaVersion != SchemaVersionV010 {
		return fmt.Errorf("schemaVersion không hợp lệ: %q", m.SchemaVersion)
	}
	if strings.TrimSpace(m.Batch) == "" {
		return errors.New("batch không được rỗng")
	}
	if len(m.Entries) == 0 {
		return errors.New("manifest phải chứa ít nhất 1 mục corpus")
	}
	seenIDs := make(map[string]struct{}, len(m.Entries))
	seenRepos := make(map[string]struct{}, len(m.Entries))
	for i, entry := range m.Entries {
		if err := validateEntry(entry); err != nil {
			return fmt.Errorf("entries[%d] (%s): %w", i, entry.ID, err)
		}
		if _, dup := seenIDs[entry.ID]; dup {
			return fmt.Errorf("trùng id %q trong cùng manifest", entry.ID)
		}
		repoKey := strings.ToLower(entry.Repo)
		if _, dup := seenRepos[repoKey]; dup {
			return fmt.Errorf("trùng repo %q trong cùng manifest", entry.Repo)
		}
		seenIDs[entry.ID] = struct{}{}
		seenRepos[repoKey] = struct{}{}
	}
	return nil
}

func validateEntry(e CorpusEntry) error {
	if !entryIDPattern.MatchString(e.ID) {
		return fmt.Errorf("id không hợp lệ: %q", e.ID)
	}
	if !repoSlugPattern.MatchString(e.Repo) {
		return fmt.Errorf("repo không đúng dạng owner/name: %q", e.Repo)
	}
	if e.RepoURL != "https://github.com/"+e.Repo {
		return fmt.Errorf("repoUrl không khớp repo: %q", e.RepoURL)
	}
	if !commitSHAPattern.MatchString(e.CommitSHA) {
		return fmt.Errorf("commitSha phải là chuỗi 40 hex thường: %q", e.CommitSHA)
	}
	if _, ok := allowedLicenses[e.License]; !ok {
		return fmt.Errorf("license %q không nằm trong tập SPDX mở được phép", e.License)
	}
	if e.ORMProfile != ProfileDrizzleV0 && e.ORMProfile != ProfileDrizzleV1 {
		return fmt.Errorf("ormProfile không hợp lệ: %q", e.ORMProfile)
	}
	if err := validateCleanRelPath("migrationsDir", e.MigrationsDir); err != nil {
		return err
	}
	if e.MigrationCount < 1 {
		return fmt.Errorf("migrationCount phải >= 1, nhận %d", e.MigrationCount)
	}
	if e.RLSProfile != "off" && e.RLSProfile != "auto" && e.RLSProfile != "on" {
		return fmt.Errorf("rlsProfile không hợp lệ: %q", e.RLSProfile)
	}
	return validateGroundTruth(e.GroundTruth)
}

func validateGroundTruth(gt GroundTruth) error {
	switch gt.ExpectedOutcome {
	case "PASS":
		if len(gt.ExpectedRules) != 0 {
			return errors.New("expectedOutcome=PASS bắt buộc expectedRules phải rỗng")
		}
	case "FAIL":
		if len(gt.ExpectedRules) == 0 {
			return errors.New("expectedOutcome=FAIL bắt buộc có ít nhất 1 expectedRule")
		}
	case "INCOMPLETE":
		// INCOMPLETE cho phép 0 hoặc nhiều rule chẩn đoán (vd NG-DB-PARSE-001).
	default:
		return fmt.Errorf("expectedOutcome không hợp lệ: %q", gt.ExpectedOutcome)
	}
	if strings.TrimSpace(gt.Notes) == "" {
		return errors.New("groundTruth.notes không được rỗng")
	}
	for i, r := range gt.ExpectedRules {
		if _, ok := allowedStage1Rules[r.RuleID]; !ok {
			return fmt.Errorf("expectedRules[%d]: ruleId %q không thuộc danh mục Stage 1 (04-sdd §3)", i, r.RuleID)
		}
		if err := validateCleanRelPath("expectedRules.file", r.File); err != nil {
			return fmt.Errorf("expectedRules[%d]: %w", i, err)
		}
		if r.MinCount < 1 {
			return fmt.Errorf("expectedRules[%d]: minCount phải >= 1", i)
		}
		if strings.TrimSpace(r.Note) == "" {
			return fmt.Errorf("expectedRules[%d]: note không được rỗng", i)
		}
	}
	return nil
}

func validateCleanRelPath(field, p string) error {
	if p == "" || p != strings.TrimSpace(p) {
		return fmt.Errorf("%s không được rỗng hoặc có khoảng trắng đầu/cuối", field)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s cấm chứa ký tự điều khiển", field)
		}
	}
	if strings.HasPrefix(p, "/") || strings.Contains(p, `\`) || strings.Contains(p, ":") {
		return fmt.Errorf("%s phải là đường dẫn tương đối chuẩn POSIX không tiền tố ổ đĩa: %q", field, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%s chứa phân đoạn không hợp lệ %q trong %q", field, seg, p)
		}
	}
	return nil
}

// assertDecodedManifestClean mã hóa lại manifest về UTF-8 rõ (không escape \uXXXX) rồi quét BR-017.
func assertDecodedManifestClean(m CorpusManifest) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return fmt.Errorf("không thể chuẩn hóa UTF-8 manifest để quét BR-017: %w", err)
	}
	return assertNoInternalOrPIIData(buf.String())
}

func assertNoInternalOrPIIData(raw string) error {
	if match := bannedBR017Pattern.FindString(raw); match != "" {
		return fmt.Errorf("vi phạm BR-017: phát hiện từ khóa nội bộ bị cấm %q", strings.TrimSpace(match))
	}
	red := redact.New()
	sanitized := red.Text(raw)
	for ruleID, hits := range red.Summary().RuleHits {
		if hits > 0 {
			return fmt.Errorf("vi phạm BR-017: phát hiện dữ liệu nhạy cảm/PII (%s)", ruleID)
		}
	}
	if sanitized != raw {
		return errors.New("vi phạm BR-017: nội dung chứa ký tự ẩn hoặc dữ liệu bị redact")
	}
	return nil
}
