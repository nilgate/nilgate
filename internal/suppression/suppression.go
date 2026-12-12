package suppression

import (
	"strings"
	"time"
)

// Directive biểu diễn một chỉ thị miễn trừ nội tuyến `nilgate-ignore` đã được phân tích từ token chú thích SQL.
type Directive struct {
	RuleID      string
	Reason      string
	Until       *time.Time
	File        string
	Line        int
	TargetLine  int // áp dụng cho cùng dòng (inline) hoặc dòng không rỗng kế tiếp (standalone)
	Valid       bool
	State       State
	InvalidNote string
}

// CanSuppressBlocking chỉ cho phép miễn trừ quy tắc blocking khi chỉ thị hợp lệ và ở trạng thái active hoặc historical.
func (d Directive) CanSuppressBlocking() bool {
	return d.Valid && (d.State == StateActive || d.State == StateHistorical)
}

// Parse trích xuất các chỉ thị nilgate-ignore từ nội dung SQL ở chế độ cục bộ (không khóa base).
func Parse(content string, now time.Time) []Directive {
	return AnalyzeSQL(AnalyzeOptions{
		SQLBytes:             []byte(content),
		EvaluationTime:       now,
		PolicyLockedFromBase: false,
	}).Directives
}

// Match tìm chỉ thị hợp lệ đang có hiệu lực miễn trừ cho cặp (ruleID, line); cấm tuyệt đối wildcard '*'.
func Match(directives []Directive, ruleID string, line int) (Directive, bool) {
	if ruleID == "" || ruleID == "*" {
		return Directive{}, false
	}
	for _, d := range directives {
		if !d.CanSuppressBlocking() {
			continue
		}
		if d.RuleID != ruleID {
			continue
		}
		if line <= 0 && d.Line == 1 {
			return d, true
		}
		if line > 0 && (d.TargetLine == line || d.Line == line) {
			return d, true
		}
	}
	return Directive{}, false
}

// MatchPending tìm chỉ thị hợp lệ đang ở trạng thái pending khớp (ruleID, line) để báo cáo SuppressionState
// mà tuyệt đối không cho phép hạ phán quyết blocking.
func MatchPending(directives []Directive, ruleID string, line int) (Directive, bool) {
	if ruleID == "" || ruleID == "*" {
		return Directive{}, false
	}
	for _, d := range directives {
		if !d.Valid || d.State != StatePending || d.RuleID != ruleID {
			continue
		}
		if line <= 0 && d.Line == 1 {
			return d, true
		}
		if line > 0 && (d.TargetLine == line || d.Line == line) {
			return d, true
		}
	}
	return Directive{}, false
}

// ScrubForeignDirectives tẩy các chỉ thị bỏ qua ngoại lai (squawk-ignore, pgfence-ignore) trong token chú thích thật
// bằng khoảng trắng đồng độ dài byte (giữ nguyên \n và \r) để bảo toàn 100% số dòng và cột.
func ScrubForeignDirectives(sqlBytes []byte, tokens []CommentToken) []byte {
	out := append([]byte(nil), sqlBytes...)
	for _, tok := range tokens {
		if !containsForeignDirective(tok.Text) || tok.Start < 0 || tok.End < tok.Start || tok.End > len(out) {
			continue
		}
		for idx := tok.Start; idx < tok.End; idx++ {
			if out[idx] != '\n' && out[idx] != '\r' {
				out[idx] = ' '
			}
		}
	}
	return out
}

func containsForeignDirective(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "squawk-ignore") || strings.Contains(lower, "pgfence-ignore")
}
