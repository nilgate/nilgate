package domain

import (
	"cmp"
	"slices"
	"strings"

	"github.com/nilgate/nilgate/internal/suppression"
)

// ForeignDirectiveKind phân loại chỉ thị bỏ qua ngoại lai bị tẩy theo BR-005.
type ForeignDirectiveKind string

const (
	ForeignDirectiveSquawk  ForeignDirectiveKind = "squawk-ignore"
	ForeignDirectivePGFence ForeignDirectiveKind = "pgfence-ignore"
)

// ScrubbedDirective ghi nhận tọa độ của một chỉ thị ngoại lai đã bị tẩy (0% nội dung SQL theo BR-012).
type ScrubbedDirective struct {
	Kind      ForeignDirectiveKind
	Line      int
	Column    int
	StartByte int
	EndByte   int
}

// ScrubResult chứa SQL đã tẩy đồng độ dài byte cùng danh sách chỉ thị ngoại lai bị gỡ bỏ.
type ScrubResult struct {
	SanitizedSQL  []byte
	Scrubbed      []ScrubbedDirective
	ScrubbedCount int
}

// ScrubForeignDirectives tẩy chỉ thị squawk-ignore / pgfence-ignore trong chú thích SQL thật, bảo toàn 100% độ dài byte và line:col.
func ScrubForeignDirectives(sqlBytes []byte) (ScrubResult, error) {
	tokens, err := suppression.ScanSQLComments(sqlBytes)
	if err != nil {
		return ScrubResult{}, err
	}
	var scrubbed []ScrubbedDirective
	for _, tok := range tokens {
		scrubbed = append(scrubbed, findDirectivesInComment(sqlBytes, tok)...)
	}
	slices.SortFunc(scrubbed, func(a, b ScrubbedDirective) int {
		return cmp.Or(cmp.Compare(a.StartByte, b.StartByte), cmp.Compare(a.Kind, b.Kind))
	})
	sanitized := suppression.ScrubForeignDirectives(sqlBytes, tokens)
	return ScrubResult{
		SanitizedSQL:  sanitized,
		Scrubbed:      scrubbed,
		ScrubbedCount: len(scrubbed),
	}, nil
}

// ScrubForeignDirectivesString là tiện ích gọi ScrubForeignDirectives trên chuỗi SQL.
func ScrubForeignDirectivesString(sql string) (ScrubResult, error) {
	return ScrubForeignDirectives([]byte(sql))
}

func findDirectivesInComment(sqlBytes []byte, tok suppression.CommentToken) []ScrubbedDirective {
	if tok.Start < 0 || tok.End < tok.Start || tok.End > len(sqlBytes) {
		return nil
	}
	lower := strings.ToLower(tok.Text)
	var out []ScrubbedDirective
	for _, needle := range []ForeignDirectiveKind{ForeignDirectiveSquawk, ForeignDirectivePGFence} {
		nStr := string(needle)
		offset := 0
		for offset < len(lower) {
			idx := strings.Index(lower[offset:], nStr)
			if idx < 0 {
				break
			}
			relStart := offset + idx
			relEnd := extendDirectiveTokenEnd(lower, relStart+len(nStr))
			absStart, absEnd := tok.Start+relStart, tok.Start+relEnd
			line, col := lineColAtByteOffset(sqlBytes, absStart)
			out = append(out, ScrubbedDirective{
				Kind:      needle,
				Line:      line,
				Column:    col,
				StartByte: absStart,
				EndByte:   absEnd,
			})
			offset = relEnd
		}
	}
	return out
}

func extendDirectiveTokenEnd(lower string, pos int) int {
	for pos < len(lower) {
		ch := lower[pos]
		if (ch >= 'a' && ch <= 'z') || ch == '-' {
			pos++
			continue
		}
		break
	}
	return pos
}

func lineColAtByteOffset(data []byte, offset int) (int, int) {
	line := 1
	lineStart := 0
	for i := 0; i < offset && i < len(data); i++ {
		if data[i] == '\n' {
			line++
			lineStart = i + 1
		}
	}
	return line, offset - lineStart + 1
}
