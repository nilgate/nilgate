package infrastructure

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// squawkRawFinding chỉ giải mã các trường siêu dữ liệu tọa độ/mã luật vô hại (tuyệt đối KHÔNG khai báo message/note/help/source theo BR-012).
type squawkRawFinding struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Column    int    `json:"column"`
	LineEnd   int    `json:"line_end"`
	ColumnEnd int    `json:"column_end"`
	RuleName  string `json:"rule_name"`
}

// DecodedSquawkIssue biểu diễn một phát hiện đã giải mã an toàn từ JSON của Squawk (tọa độ 1-based, 0% SQL thô theo BR-012).
type DecodedSquawkIssue struct {
	File      string
	StartLine int
	EndLine   int
	Column    int
	RuleName  string
}

// DecodeSquawkJSON giải mã mảng JSON đầu ra của Squawk, cắt bỏ 100% trường thông điệp/đoạn trích SQL thô.
func DecodeSquawkJSON(raw []byte) ([]DecodedSquawkIssue, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, fmt.Errorf("invalid squawk json payload")
	}
	var items []squawkRawFinding
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return nil, fmt.Errorf("failed to decode squawk json payload")
	}
	out := make([]DecodedSquawkIssue, 0, len(items))
	for _, it := range items {
		rule := strings.ToLower(strings.TrimSpace(it.RuleName))
		if rule == "" || rule == "syntax-error" {
			continue
		}
		startLine := max(it.Line+1, 1)
		endLine := max(it.LineEnd+1, startLine)
		col := max(it.Column+1, 1)
		out = append(out, DecodedSquawkIssue{
			File:      strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(it.File), "\\", "/"), "./"),
			StartLine: startLine,
			EndLine:   endLine,
			Column:    col,
			RuleName:  rule,
		})
	}
	return out, nil
}
