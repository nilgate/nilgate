package domain

import (
	"fmt"
	"strings"
	"testing"
)

func TestSquawkCatalog_Complete26RulesAndInvariants(t *testing.T) {
	t.Run("đủ đúng 26 quy tắc NG-DB-SQK-R01..R16 và L01..L10, không trùng mã/tên, đúng modeCeiling và docsUrl", func(t *testing.T) {
		all := AllSquawkRules()
		if len(all) != 26 {
			t.Fatalf("kỳ vọng đúng 26 quy tắc, nhận %d", len(all))
		}
		seenIDs := make(map[string]bool, len(all))
		seenNames := make(map[string]bool, len(all))
		countR, countL, indexRules := 0, 0, 0

		for _, s := range all {
			if seenIDs[s.RuleID] || seenNames[s.SquawkName] {
				t.Fatalf("trùng RuleID hoặc SquawkName: %+v", s)
			}
			seenIDs[s.RuleID] = true
			seenNames[s.SquawkName] = true
			switch s.Family {
			case FamilyR:
				countR++
			case FamilyL:
				countL++
			}
			if s.IsIndexCreationRule {
				indexRules++
			}
			wantURL := "https://nilgate.ap.vn/docs/rules/" + strings.ToLower(s.RuleID)
			if s.DefaultSeverity != "warning" || s.ModeCeiling != "blocking" || s.DocsURL != wantURL {
				t.Fatalf("bất biến severity/ceiling/docsUrl sai cho %s: %+v", s.RuleID, s)
			}
			if s.MessageEN == "" || s.MessageVI == "" || s.SafeFixHintEN == "" || s.SafeFixHintVI == "" {
				t.Fatalf("thiếu thông điệp/gợi ý song ngữ cho %s", s.RuleID)
			}
		}
		if countR != 16 || countL != 10 || indexRules != 1 {
			t.Fatalf("sai phân bổ họ quy tắc: R=%d L=%d indexRules=%d", countR, countL, indexRules)
		}
		for i := 1; i <= 16; i++ {
			id := fmt.Sprintf("NG-DB-SQK-R%02d", i)
			if _, ok := LookupSquawkRuleByID(id); !ok {
				t.Fatalf("thiếu mã quy tắc Họ R: %s", id)
			}
		}
		for i := 1; i <= 10; i++ {
			id := fmt.Sprintf("NG-DB-SQK-L%02d", i)
			if _, ok := LookupSquawkRuleByID(id); !ok {
				t.Fatalf("thiếu mã quy tắc Họ L: %s", id)
			}
		}
	})
}

func TestSquawkCatalog_LookupAliasesAndPolicyEnablement(t *testing.T) {
	t.Run("tra cứu 2 chiều gồm cả alias R01/R02/R03/L01 và bỏ qua an toàn các rule style ngoài danh mục", func(t *testing.T) {
		wantByName := map[string]string{
			"require-concurrent-index-creation": "NG-DB-SQK-R01",
			"PREFER-CONCURRENT-INDEX":           "NG-DB-SQK-R01",
			"constraint-missing-not-valid":      "NG-DB-SQK-R02",
			"adding-foreign-key-constraint":     "NG-DB-SQK-R02",
			"adding-not-nullable-field":         "NG-DB-SQK-R03",
			"adding-required-field":             "NG-DB-SQK-R03",
			"changing-column-type":              "NG-DB-SQK-R04",
			"require-concurrent-index-deletion": "NG-DB-SQK-R05",
			"disallowed-unique-constraint":      "NG-DB-SQK-R06",
			"require-lock-timeout":              "NG-DB-SQK-L01",
			"require-timeout-settings":          "NG-DB-SQK-L01",
		}
		for name, wantID := range wantByName {
			got, ok := LookupSquawkRule(" " + name + " ")
			if !ok || got.RuleID != wantID {
				t.Fatalf("LookupSquawkRule(%q) = (%s, %v), kỳ vọng %s", name, got.RuleID, ok, wantID)
			}
		}
		for _, ignored := range []string{"prefer-robust-stmts", "prefer-bigint-over-int", "prefer-timestamp-tz", "", "unknown-rule"} {
			if _, ok := LookupSquawkRule(ignored); ok {
				t.Fatalf("rule ngoài danh mục %q không được ánh xạ", ignored)
			}
		}
	})

	t.Run("kiểm soát ActiveByDefault, SupersededByNativeRule và IsRuleEnabledForPolicy chống nổ FDR", func(t *testing.T) {
		r01, _ := LookupSquawkRuleByID("ng-db-sqk-r01")
		r14, _ := LookupSquawkRuleByID("NG-DB-SQK-R14")
		l02, _ := LookupSquawkRuleByID("NG-DB-SQK-L02")
		l03, _ := LookupSquawkRuleByID("NG-DB-SQK-L03")
		l07, _ := LookupSquawkRuleByID("NG-DB-SQK-L07")

		if !r01.IsIndexCreationRule || !IsRuleEnabledForPolicy(r01, nil) {
			t.Fatalf("R01 phải là IsIndexCreationRule và bật mặc định: %+v", r01)
		}
		if IsRuleEnabledForPolicy(r14, nil) || IsRuleEnabledForPolicy(l02, nil) || IsRuleEnabledForPolicy(l03, nil) || IsRuleEnabledForPolicy(l07, nil) {
			t.Fatalf("R14/L02/L03/L07 phải tắt mặc định khi chưa cấu hình tường minh")
		}
		if l03.SupersededByNativeRule != "NG-DB-DRZ-002" || l07.SupersededByNativeRule != "NG-DB-DRZ-005" {
			t.Fatalf("thiếu cờ SupersededByNativeRule cho L03/L07: L03=%+v L07=%+v", l03, l07)
		}
		if !IsRuleEnabledForPolicy(r14, map[string]bool{"NG-DB-SQK-R14": true}) || !IsRuleEnabledForPolicy(l02, map[string]bool{"NG-DB-SQK-L02": true}) {
			t.Fatalf("cấu hình tường minh trong GatePolicy phải bật được R14/L02")
		}
	})
}
