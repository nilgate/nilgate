package infrastructure

import (
	"fmt"
	"strings"
	"testing"
)

func TestDecodeSquawkJSON_BR012ZeroLeakAndOneBasedCoords(t *testing.T) {
	t.Run("BR-012: cắt bỏ 100% message/note/help chứa PII từ Squawk, đổi 0-based -> 1-based và bỏ syntax-error", func(t *testing.T) {
		pii := "SECRET_CCCD_079099123456"
		raw := []byte(`[
			{"file":"drizzle/0001.sql","line":4,"column":0,"line_end":4,"column_end":35,"level":"Warning","message":"ALTER TABLE users WHERE cccd = '` + pii + `'","note":"` + pii + `","help":"` + pii + `","rule_name":"require-concurrent-index-creation"},
			{"file":"drizzle/0001.sql","line":8,"column":2,"line_end":9,"column_end":10,"message":"syntax err ` + pii + `","rule_name":"syntax-error"}
		]`)
		got, err := DecodeSquawkJSON(raw)
		if err != nil {
			t.Fatalf("DecodeSquawkJSON thất bại: %v", err)
		}
		if len(got) != 1 {
			t.Fatalf("phải bỏ syntax-error và giữ 1 phát hiện, nhận %d: %+v", len(got), got)
		}
		if got[0].File != "drizzle/0001.sql" || got[0].StartLine != 5 || got[0].EndLine != 5 || got[0].Column != 1 || got[0].RuleName != "require-concurrent-index-creation" {
			t.Fatalf("tọa độ 1-based hoặc RuleName sai: %+v", got[0])
		}
		if strings.Contains(fmt.Sprintf("%+v", got), pii) {
			t.Fatalf("vi phạm BR-012: rò PII vào DecodedSquawkIssue: %+v", got)
		}
		if _, badErr := DecodeSquawkJSON([]byte("not-json")); badErr == nil {
			t.Fatalf("JSON hỏng phải trả lỗi")
		}
	})

	t.Run("ExtractSQLTargets trích đúng Schema/Table/Operation theo dải dòng qua pgparse WASM", func(t *testing.T) {
		sqlSrc := "SET lock_timeout = '2s';\nALTER TABLE billing.invoices ADD COLUMN paid boolean NOT NULL;\nCREATE INDEX idx_inv_paid ON billing.invoices (paid);\n"
		targets := ExtractSQLTargets(sqlSrc)
		s2, t2, op2 := MatchTargetForLine(targets, 2)
		s3, t3, op3 := MatchTargetForLine(targets, 3)
		if s2 != "billing" || t2 != "invoices" || op2 != "alter_table" {
			t.Fatalf("dòng 2 trích target sai: (%q, %q, %q)", s2, t2, op2)
		}
		if s3 != "billing" || t3 != "invoices" || op3 != "create_index" {
			t.Fatalf("dòng 3 trích target sai: (%q, %q, %q)", s3, t3, op3)
		}
	})
}
