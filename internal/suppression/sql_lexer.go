package suppression

import "bytes"

// CommentKind phân loại token chú thích SQL theo chuẩn PostgreSQL.
type CommentKind string

const (
	CommentKindLine  CommentKind = "SQL_COMMENT"
	CommentKindBlock CommentKind = "C_STYLE_COMMENT"
)

// CommentToken biểu diễn một token chú thích SQL thật sự (ngoài hằng chuỗi và định danh).
type CommentToken struct {
	Kind  CommentKind
	Start int    // vị trí byte bắt đầu (inclusive) trong sqlBytes
	End   int    // vị trí byte kết thúc (exclusive) trong sqlBytes
	Line  int    // số dòng bắt đầu (1-based)
	Text  string // nguyên văn chuỗi byte của token chú thích
}

// CommentScanner là cổng quét token chú thích SQL để E1 cắm libpg_query Scan mà không đổi parser/state.
type CommentScanner func([]byte) ([]CommentToken, error)

// ScanSQLComments quét tuần tự mã nguồn SQL chuẩn PostgreSQL để trích xuất chỉ các token chú thích thật,
// bỏ qua định danh (kể cả định danh chứa $ như a$b$c), chuỗi '...', E'...', dollar-quoted và định danh "...".
func ScanSQLComments(sqlBytes []byte) ([]CommentToken, error) {
	tokens := make([]CommentToken, 0)
	n := len(sqlBytes)
	line := 1

	for i := 0; i < n; {
		b := sqlBytes[i]
		if b == '-' && i+1 < n && sqlBytes[i+1] == '-' {
			start := i
			i = scanLineComment(sqlBytes, i)
			tokens = append(tokens, CommentToken{Kind: CommentKindLine, Start: start, End: i, Line: line, Text: string(sqlBytes[start:i])})
			continue
		}
		if b == '/' && i+1 < n && sqlBytes[i+1] == '*' {
			start, startLine := i, line
			i, line = scanBlockComment(sqlBytes, i, line)
			tokens = append(tokens, CommentToken{Kind: CommentKindBlock, Start: start, End: i, Line: startLine, Text: string(sqlBytes[start:i])})
			continue
		}
		if (b == 'E' || b == 'e') && i+1 < n && sqlBytes[i+1] == '\'' && (i == 0 || !isSQLIdentChar(sqlBytes[i-1])) {
			i, line = scanQuotedString(sqlBytes, i+1, line, true)
			continue
		}
		if isSQLIdentStart(b) {
			i = scanUnquotedIdent(sqlBytes, i)
			continue
		}
		if b == '\'' {
			i, line = scanQuotedString(sqlBytes, i, line, false)
			continue
		}
		if b == '"' {
			i, line = scanDoubleQuotedIdent(sqlBytes, i, line)
			continue
		}
		if b == '$' {
			i, line = scanDollarToken(sqlBytes, i, line)
			continue
		}
		if b == '\n' {
			line++
		}
		i++
	}
	return tokens, nil
}

func scanUnquotedIdent(sqlBytes []byte, i int) int {
	n := len(sqlBytes)
	for i < n && isSQLIdentChar(sqlBytes[i]) {
		i++
	}
	return i
}

func scanDollarToken(sqlBytes []byte, i, line int) (int, int) {
	n := len(sqlBytes)
	if i+1 < n && sqlBytes[i+1] >= '0' && sqlBytes[i+1] <= '9' {
		i += 2
		for i < n && sqlBytes[i] >= '0' && sqlBytes[i] <= '9' {
			i++
		}
		return i, line
	}
	if i == 0 || !isSQLIdentChar(sqlBytes[i-1]) {
		if tag, ok := matchDollarTag(sqlBytes, i); ok {
			return scanDollarQuoted(sqlBytes, i, tag, line)
		}
	}
	return i + 1, line
}

func scanLineComment(sqlBytes []byte, i int) int {
	n := len(sqlBytes)
	for i < n && sqlBytes[i] != '\n' {
		i++
	}
	return i
}

func scanBlockComment(sqlBytes []byte, i, line int) (int, int) {
	n := len(sqlBytes)
	depth := 1
	i += 2
	for i < n && depth > 0 {
		if sqlBytes[i] == '/' && i+1 < n && sqlBytes[i+1] == '*' {
			depth++
			i += 2
			continue
		}
		if sqlBytes[i] == '*' && i+1 < n && sqlBytes[i+1] == '/' {
			depth--
			i += 2
			continue
		}
		if sqlBytes[i] == '\n' {
			line++
		}
		i++
	}
	return i, line
}

func scanQuotedString(sqlBytes []byte, i, line int, allowBackslash bool) (int, int) {
	n := len(sqlBytes)
	i++ // bỏ qua dấu nháy đơn mở đầu
	for i < n {
		b := sqlBytes[i]
		if allowBackslash && b == '\\' {
			if i+1 < n {
				if sqlBytes[i+1] == '\n' {
					line++
				}
				i += 2
				continue
			}
			return n, line
		}
		if b == '\'' {
			if i+1 < n && sqlBytes[i+1] == '\'' {
				i += 2
				continue
			}
			return i + 1, line
		}
		if b == '\n' {
			line++
		}
		i++
	}
	return n, line
}

func scanDoubleQuotedIdent(sqlBytes []byte, i, line int) (int, int) {
	n := len(sqlBytes)
	i++ // bỏ qua dấu ngoặc kép mở đầu
	for i < n {
		b := sqlBytes[i]
		if b == '"' {
			if i+1 < n && sqlBytes[i+1] == '"' {
				i += 2
				continue
			}
			return i + 1, line
		}
		if b == '\n' {
			line++
		}
		i++
	}
	return n, line
}

// matchDollarTag kiểm tra nhãn $$ hoặc $tag$ (cấm chữ số ở ký tự đầu để không nhầm với tham số $1).
func matchDollarTag(sqlBytes []byte, pos int) (string, bool) {
	n := len(sqlBytes)
	if pos+1 >= n || sqlBytes[pos] != '$' {
		return "", false
	}
	if sqlBytes[pos+1] == '$' {
		return "$$", true
	}
	if !isSQLIdentStart(sqlBytes[pos+1]) {
		return "", false
	}
	for j := pos + 2; j < n; j++ {
		if sqlBytes[j] == '$' {
			return string(sqlBytes[pos : j+1]), true
		}
		if !isDollarTagPart(sqlBytes[j]) {
			return "", false
		}
	}
	return "", false
}

func scanDollarQuoted(sqlBytes []byte, i int, tag string, line int) (int, int) {
	startBody := i + len(tag)
	tagBytes := []byte(tag)
	relEnd := bytes.Index(sqlBytes[startBody:], tagBytes)
	if relEnd < 0 {
		line += bytes.Count(sqlBytes[startBody:], []byte{'\n'})
		return len(sqlBytes), line
	}
	end := startBody + relEnd + len(tagBytes)
	line += bytes.Count(sqlBytes[startBody:end], []byte{'\n'})
	return end, line
}

func isSQLIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b >= 0x80
}

func isSQLIdentChar(b byte) bool {
	return isSQLIdentStart(b) || (b >= '0' && b <= '9') || b == '$'
}

func isDollarTagPart(b byte) bool {
	return isSQLIdentStart(b) || (b >= '0' && b <= '9')
}
