package i18n

import (
	"slices"
	"strings"
)

const (
	stage1Tag         = "stage1"
	docsURLBasePrefix = "https://nilgate.ap.vn/docs/rules/"
)

// RuleCatalogEntry mô tả siêu dữ liệu và bản dịch chuẩn của một quy tắc Stage 1 (SPEC-001 S-001.3 / F-20).
type RuleCatalogEntry struct {
	RuleID             string
	Family             string
	DefaultSeverity    string
	ModeCeiling        string
	Stage              string
	Title              string
	Summary            string
	DefaultMessage     string
	DefaultSafeFixHint string
	DocsURL            string
}

var (
	catalogENByID map[string]RuleCatalogEntry
	catalogVIByID map[string]RuleCatalogEntry
	sortedStage1  []string
)

func init() {
	catalogENByID = buildCatalogMap(coreAndNativeRulesEN, squawkRulesEN)
	catalogVIByID = buildCatalogMap(coreAndNativeRulesVI, squawkRulesVI)
	sortedStage1 = make([]string, 0, len(catalogENByID))
	for id := range catalogENByID {
		sortedStage1 = append(sortedStage1, id)
	}
	slices.Sort(sortedStage1)
}

func buildCatalogMap(groups ...[]RuleCatalogEntry) map[string]RuleCatalogEntry {
	out := make(map[string]RuleCatalogEntry, 37)
	for _, list := range groups {
		for _, item := range list {
			item.RuleID = strings.ToUpper(strings.TrimSpace(item.RuleID))
			item.Stage = stage1Tag
			item.DocsURL = docsURLBasePrefix + strings.ToLower(item.RuleID)
			out[item.RuleID] = item
		}
	}
	return out
}

func normalizeLang(lang string) string {
	if strings.EqualFold(strings.TrimSpace(lang), "vi") {
		return "vi"
	}
	return "en"
}

// Stage1RuleIDs trả về đủ 37 mã quy tắc Stage 1 theo thứ tự tất định.
func Stage1RuleIDs() []string {
	return slices.Clone(sortedStage1)
}

// Catalog trả về danh mục bản sao đã sắp xếp tất định theo RuleID cho ngôn ngữ đích ("en" hoặc "vi").
func Catalog(lang string) []RuleCatalogEntry {
	src := catalogENByID
	if normalizeLang(lang) == "vi" {
		src = catalogVIByID
	}
	out := make([]RuleCatalogEntry, 0, len(sortedStage1))
	for _, id := range sortedStage1 {
		if entry, ok := src[id]; ok {
			out = append(out, entry)
		}
	}
	return out
}

// Lookup tra cứu thông tin quy tắc theo ngôn ngữ (mặc định fallback "en") không phân biệt hoa/thường mã quy tắc.
func Lookup(lang, ruleID string) (RuleCatalogEntry, bool) {
	key := strings.ToUpper(strings.TrimSpace(ruleID))
	if key == "" {
		return RuleCatalogEntry{}, false
	}
	if normalizeLang(lang) == "vi" {
		entry, ok := catalogVIByID[key]
		return entry, ok
	}
	entry, ok := catalogENByID[key]
	return entry, ok
}
