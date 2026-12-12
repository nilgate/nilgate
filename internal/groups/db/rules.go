package db

import (
	"fmt"

	"github.com/nilgate/nilgate/internal/pgparse"
	"github.com/nilgate/nilgate/internal/suppression"
)

// RegisteredRules trả về danh mục mã quy tắc công khai chuẩn theo 04-sdd.md §3 phục vụ kiểm tra miễn trừ.
func RegisteredRules() map[string]bool {
	rules := map[string]bool{
		"NG-CORE-POL-001": true,
		"NG-CORE-SUP-001": true,
		"NG-DB-PARSE-001": true,
		"NG-DB-DRZ-001":   true,
		"NG-DB-DRZ-002":   true,
		"NG-DB-DRZ-003":   true,
		"NG-DB-DRZ-004":   true,
		"NG-DB-DRZ-005":   true,
		"NG-DB-RLS-001":   true,
		"NG-DB-RLS-002":   true,
		"NG-DB-RLS-003":   true,
		"NG-DB-DRF-001":   true,
		"NG-DB-DRF-002":   true,
		"NG-DB-DRF-003":   true,
		"NG-DB-DRF-004":   true,
		"NG-DB-SUB-001":   true,
		"NG-DB-RST-001":   true,
		"NG-DB-RST-002":   true,
	}
	for i := 1; i <= 16; i++ {
		rules[fmt.Sprintf("NG-DB-SQK-R%02d", i)] = true
	}
	for i := 1; i <= 10; i++ {
		rules[fmt.Sprintf("NG-DB-SQK-L%02d", i)] = true
	}
	return rules
}

// CommentScanner kết nối bộ quét chú thích PostgreSQL 17.7 (pgparse.ScanComments) vào suppression.CommentScanner;
// khi gặp lỗi từ vựng ở cuối tệp, tự động fallback sang ScanSQLComments để bảo toàn chỉ thị phía trên dòng lỗi.
func CommentScanner() suppression.CommentScanner {
	return func(sqlBytes []byte) ([]suppression.CommentToken, error) {
		pgTokens, err := pgparse.ScanComments(sqlBytes)
		if err != nil {
			return suppression.ScanSQLComments(sqlBytes)
		}
		out := make([]suppression.CommentToken, 0, len(pgTokens))
		for _, tok := range pgTokens {
			out = append(out, suppression.CommentToken{
				Kind:  suppression.CommentKind(tok.Kind),
				Start: tok.Start,
				End:   tok.End,
				Line:  tok.Line,
				Text:  tok.Text,
			})
		}
		return out, nil
	}
}
