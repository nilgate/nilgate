package pgparse

import pg_query "github.com/pganalyze/pg_query_go/v6"

// CommentKind phân loại token chú thích SQL chuẩn PostgreSQL.
type CommentKind string

const (
	CommentKindLine  CommentKind = "SQL_COMMENT"
	CommentKindBlock CommentKind = "C_STYLE_COMMENT"
)

// CommentToken biểu diễn một chú thích SQL thật sự tách từ bộ quét PostgreSQL 17.7.
type CommentToken struct {
	Kind   CommentKind
	Start  int
	End    int
	Line   int
	Column int
	Text   string
}

// ScanComments quét mã nguồn SQL bằng bộ quét PostgreSQL 17.7 thật và trả về chỉ các token chú thích thật,
// bỏ qua 100% hằng chuỗi ('...', E'...', $$...$$, $tag$...$tag$) và định danh ("...", a$b$c).
func ScanComments(sqlBytes []byte) ([]CommentToken, error) {
	sqlText := string(sqlBytes)
	scanRes, err := ScanProto(sqlText)
	if err != nil {
		return nil, err
	}
	return extractCommentsFromScan(sqlText, newLineIndex(sqlText), scanRes), nil
}

func extractCommentsFromScan(sqlText string, idx lineIndex, scanRes *pg_query.ScanResult) []CommentToken {
	tokens := make([]CommentToken, 0)
	for _, tok := range scanRes.GetTokens() {
		kind, ok := commentKindFromToken(tok.GetToken())
		if !ok {
			continue
		}
		start, end, valid := tokenByteRange(tok, len(sqlText))
		if !valid {
			continue
		}
		line, col := idx.lineColAtByte(sqlText, start)
		tokens = append(tokens, CommentToken{
			Kind:   kind,
			Start:  start,
			End:    end,
			Line:   line,
			Column: col,
			Text:   sqlText[start:end],
		})
	}
	return tokens
}

func commentKindFromToken(tok pg_query.Token) (CommentKind, bool) {
	switch tok {
	case pg_query.Token_SQL_COMMENT:
		return CommentKindLine, true
	case pg_query.Token_C_COMMENT:
		return CommentKindBlock, true
	default:
		return "", false
	}
}

func tokenByteRange(tok *pg_query.ScanToken, maxLen int) (int, int, bool) {
	start := int(tok.GetStart())
	end := int(tok.GetEnd())
	if start < 0 || end < start || end > maxLen {
		return 0, 0, false
	}
	return start, end, true
}
