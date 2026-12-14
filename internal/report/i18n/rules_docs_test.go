package i18n

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type ruleDocFrontmatter struct {
	RuleID             string   `yaml:"ruleId"`
	Title              string   `yaml:"title"`
	Group              string   `yaml:"group"`
	Family             string   `yaml:"family"`
	Stage              string   `yaml:"stage"`
	DefaultSeverity    string   `yaml:"defaultSeverity"`
	ModeCeiling        string   `yaml:"modeCeiling"`
	BusinessRules      []string `yaml:"businessRules"`
	DocsURL            string   `yaml:"docsUrl"`
	SquawkRule         string   `yaml:"squawkRule"`
	ActiveByDefault    bool     `yaml:"activeByDefault"`
	ConfigurableParams bool     `yaml:"configurableParams"`
}

func TestStage1RuleMarkdownDocs_CompleteAndValid(t *testing.T) {
	docsDir := filepath.Join("..", "..", "..", "docs", "rules")
	expectedIDs := expectedDBStage1IDs()
	if len(expectedIDs) != 35 {
		t.Fatalf("kỳ vọng đúng 35 quy tắc NG-DB-* Stage 1, nhận %d", len(expectedIDs))
	}

	entries, err := os.ReadDir(docsDir)
	if err != nil {
		t.Fatalf("không thể đọc thư mục %s: %v", docsDir, err)
	}
	expectedFiles := make(map[string]string, len(expectedIDs))
	for _, id := range expectedIDs {
		expectedFiles[strings.ToLower(id)+".md"] = id
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		if _, ok := expectedFiles[e.Name()]; !ok {
			t.Errorf("phát hiện tệp quy tắc mồ côi/lạ ngoài danh sách 35 mã Stage 1: %s", e.Name())
		}
	}

	for _, id := range expectedIDs {
		fileName := strings.ToLower(id) + ".md"
		raw, err := os.ReadFile(filepath.Join(docsDir, fileName))
		if err != nil {
			t.Errorf("thiếu tệp tài liệu chuẩn %s: %v", fileName, err)
			continue
		}
		verifySingleRuleDoc(t, fileName, id, string(raw))
	}
}

func expectedDBStage1IDs() []string {
	var out []string
	for _, id := range Stage1RuleIDs() {
		if strings.HasPrefix(id, "NG-DB-") {
			out = append(out, id)
		}
	}
	return out
}

func verifySingleRuleDoc(t *testing.T, fileName, ruleID, content string) {
	t.Helper()
	fmRaw, body, ok := splitYAMLFrontmatter(content)
	if !ok {
		t.Errorf("%s: thiếu hoặc sai cặp dấu phân tách frontmatter ---", fileName)
		return
	}
	var fm ruleDocFrontmatter
	dec := yaml.NewDecoder(bytes.NewReader([]byte(fmRaw)))
	dec.KnownFields(true)
	if err := dec.Decode(&fm); err != nil {
		t.Errorf("%s: YAML frontmatter không hợp lệ theo lược đồ chặt: %v", fileName, err)
		return
	}
	verifyFrontmatterParity(t, fileName, ruleID, fm)
	verifyMarkdownStructure(t, fileName, ruleID, fm.Title, body)
}

func verifyFrontmatterParity(t *testing.T, fileName, ruleID string, fm ruleDocFrontmatter) {
	t.Helper()
	en, ok := Lookup("en", ruleID)
	if !ok {
		t.Fatalf("không tìm thấy %s trong i18n catalog", ruleID)
	}
	if fm.RuleID != en.RuleID || fm.Title != en.Title || fm.Stage != en.Stage ||
		fm.DefaultSeverity != en.DefaultSeverity || fm.ModeCeiling != en.ModeCeiling || fm.DocsURL != en.DocsURL {
		t.Errorf("%s: frontmatter lệch i18n catalog: fm=%+v en=%+v", fileName, fm, en)
	}
	if fm.Group != "db" || len(fm.BusinessRules) == 0 {
		t.Errorf("%s: group phải là \"db\" và businessRules không được rỗng: %+v", fileName, fm)
	}
	allowedFamilies := []string{"PARSE", "DRZ", "SQK-R", "SQK-L", "RLS"}
	if !slices.Contains(allowedFamilies, fm.Family) {
		t.Errorf("%s: family %q không nằm trong %v", fileName, fm.Family, allowedFamilies)
	}
	isSquawk := strings.HasPrefix(ruleID, "NG-DB-SQK-")
	if isSquawk && strings.TrimSpace(fm.SquawkRule) == "" {
		t.Errorf("%s: quy tắc Squawk phải khai báo squawkRule không rỗng", fileName)
	}
	if !isSquawk && strings.TrimSpace(fm.SquawkRule) != "" {
		t.Errorf("%s: quy tắc bản địa phải để squawkRule rỗng, nhận %q", fileName, fm.SquawkRule)
	}
}

func verifyMarkdownStructure(t *testing.T, fileName, ruleID, title, body string) {
	t.Helper()
	wantH1 := "# " + ruleID + " — " + title
	h1Count := 0
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "# ") {
			h1Count++
			if strings.TrimSpace(line) != wantH1 {
				t.Errorf("%s: thẻ H1 không khớp chuẩn %q, nhận %q", fileName, wantH1, line)
			}
		}
	}
	if h1Count != 1 {
		t.Errorf("%s: phải có đúng 1 thẻ H1, nhận %d", fileName, h1Count)
	}

	answerBlock := extractAnswerFirstBlock(body)
	words := len(strings.Fields(answerBlock))
	if words < 40 || words > 60 {
		t.Errorf("%s: khối trả lời nhanh đầu trang phải đạt 40-60 từ, nhận %d từ (%q)", fileName, words, answerBlock)
	}

	for _, sec := range []string{"## Properties", "## Examples", "### Bad", "### Good", "## Configuration"} {
		if !strings.Contains(body, sec) {
			t.Errorf("%s: thiếu mục bắt buộc %q", fileName, sec)
		}
	}
	verifyCodeBlocksAndForbidden(t, fileName, ruleID, body)
}

func verifyCodeBlocksAndForbidden(t *testing.T, fileName, ruleID, body string) {
	t.Helper()
	_, afterBad, hasBad := strings.Cut(body, "### Bad")
	badSec, afterGood, hasGood := strings.Cut(afterBad, "### Good")
	goodSec, configSec, hasCfg := strings.Cut(afterGood, "## Configuration")
	if !hasBad || !hasGood || !hasCfg {
		t.Errorf("%s: thứ tự các mục ### Bad -> ### Good -> ## Configuration không đúng", fileName)
		return
	}
	if !hasCodeFence(badSec, "sql") && !hasCodeFence(badSec, "json") {
		t.Errorf("%s: mục ### Bad thiếu khối mã ```sql hoặc ```json", fileName)
	}
	if !hasCodeFence(goodSec, "sql") && !hasCodeFence(goodSec, "json") {
		t.Errorf("%s: mục ### Good thiếu khối mã ```sql hoặc ```json", fileName)
	}
	if !hasCodeFence(configSec, "yaml") {
		t.Errorf("%s: mục ## Configuration thiếu khối mã ```yaml", fileName)
	}
	if ruleID == "NG-DB-DRZ-002" || ruleID == "NG-DB-SQK-R01" {
		if !strings.Contains(body, "ON ONLY") || !strings.Contains(body, "ATTACH PARTITION") {
			t.Errorf("%s: bắt buộc chứa hướng dẫn bảng phân vùng gồm ON ONLY và ATTACH PARTITION", fileName)
		}
	}
	lower := strings.ToLower(body)
	for _, banned := range []string{"todo", "tbd", "fixme", "retainly", "angia", "angen", "famizi"} {
		if strings.Contains(lower, banned) {
			t.Errorf("%s: vi phạm BR-017/chất lượng do chứa từ cấm %q", fileName, banned)
		}
	}
}

func splitYAMLFrontmatter(raw string) (string, string, bool) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	if !strings.HasPrefix(normalized, "---\n") {
		return "", "", false
	}
	rest := normalized[4:]
	fm, body, ok := strings.Cut(rest, "\n---\n")
	if !ok {
		return "", "", false
	}
	return fm, body, true
}

func extractAnswerFirstBlock(body string) string {
	lines := strings.Split(body, "\n")
	inH1 := false
	var para []string
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if !inH1 {
			if strings.HasPrefix(line, "# ") {
				inH1 = true
			}
			continue
		}
		if line == "" {
			if len(para) > 0 {
				break
			}
			continue
		}
		if strings.HasPrefix(line, "#") {
			break
		}
		para = append(para, line)
	}
	return strings.Join(para, " ")
}

func hasCodeFence(section, lang string) bool {
	return strings.Contains(section, "```"+lang+"\n")
}
