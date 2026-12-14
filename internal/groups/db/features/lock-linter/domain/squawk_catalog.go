package domain

import (
	"slices"
	"strings"
)

// SquawkFamily phân nhóm 26 quy tắc khóa bảng theo BR-035 / SPEC-014 (Họ R phụ thuộc quy mô bảng, Họ L không hạ trên bảng nhỏ).
type SquawkFamily string

const (
	FamilyR SquawkFamily = "R"
	FamilyL SquawkFamily = "L"

	squawkDocsBaseURL = "https://nilgate.ap.vn/docs/rules/"
)

// SquawkRuleSpec định nghĩa ánh xạ tĩnh giữa quy tắc Squawk v2.75.0 và mã chuẩn hóa NG-DB-SQK-* của dlatch (0% SQL thô theo BR-012).
type SquawkRuleSpec struct {
	RuleID                 string
	SquawkName             string
	SquawkAliases          []string
	Family                 SquawkFamily
	DefaultSeverity        string
	ModeCeiling            string
	DocsURL                string
	IsIndexCreationRule    bool
	ActiveByDefault        bool
	SupersededByNativeRule string
	MessageEN              string
	MessageVI              string
	SafeFixHintEN          string
	SafeFixHintVI          string
}

var (
	allSquawkSpecs   []SquawkRuleSpec
	squawkByNameIdx  map[string]SquawkRuleSpec
	squawkByRuleIDIx map[string]SquawkRuleSpec
)

func init() {
	combined := make([]SquawkRuleSpec, 0, len(familyRSpecs)+len(familyLSpecs))
	combined = append(combined, familyRSpecs...)
	combined = append(combined, familyLSpecs...)

	allSquawkSpecs = make([]SquawkRuleSpec, 0, len(combined))
	squawkByNameIdx = make(map[string]SquawkRuleSpec, len(combined)*2)
	squawkByRuleIDIx = make(map[string]SquawkRuleSpec, len(combined))

	for _, s := range combined {
		if s.DefaultSeverity == "" {
			s.DefaultSeverity = "warning"
		}
		if s.ModeCeiling == "" {
			s.ModeCeiling = "blocking"
		}
		if s.DocsURL == "" {
			s.DocsURL = squawkDocsBaseURL + strings.ToLower(s.RuleID)
		}
		allSquawkSpecs = append(allSquawkSpecs, s)
		squawkByRuleIDIx[strings.ToUpper(s.RuleID)] = s
		squawkByNameIdx[strings.ToLower(s.SquawkName)] = s
		for _, alias := range s.SquawkAliases {
			squawkByNameIdx[strings.ToLower(alias)] = s
		}
	}
}

// AllSquawkRules trả về bản sao danh mục đủ 26 quy tắc (R01..R16, L01..L10) theo thứ tự tất định.
func AllSquawkRules() []SquawkRuleSpec {
	out := make([]SquawkRuleSpec, len(allSquawkSpecs))
	for i, s := range allSquawkSpecs {
		s.SquawkAliases = slices.Clone(s.SquawkAliases)
		out[i] = s
	}
	return out
}

// LookupSquawkRule tra cứu đặc tả quy tắc theo tên gốc Squawk hoặc alias (không phân biệt hoa thường).
func LookupSquawkRule(squawkName string) (SquawkRuleSpec, bool) {
	key := strings.ToLower(strings.TrimSpace(squawkName))
	spec, ok := squawkByNameIdx[key]
	if !ok {
		return SquawkRuleSpec{}, false
	}
	spec.SquawkAliases = slices.Clone(spec.SquawkAliases)
	return spec, true
}

// LookupSquawkRuleByID tra cứu đặc tả quy tắc theo mã chuẩn hóa NG-DB-SQK-* (không phân biệt hoa thường).
func LookupSquawkRuleByID(ruleID string) (SquawkRuleSpec, bool) {
	key := strings.ToUpper(strings.TrimSpace(ruleID))
	spec, ok := squawkByRuleIDIx[key]
	if !ok {
		return SquawkRuleSpec{}, false
	}
	spec.SquawkAliases = slices.Clone(spec.SquawkAliases)
	return spec, true
}

// IsRuleEnabledForPolicy quyết định quy tắc có bật theo mặc định hoặc cấu hình tường minh từ GatePolicy hay không.
func IsRuleEnabledForPolicy(spec SquawkRuleSpec, explicitPolicyRules map[string]bool) bool {
	if spec.RuleID == "" {
		return false
	}
	if spec.ActiveByDefault {
		return true
	}
	return explicitPolicyRules[spec.RuleID]
}
