package pgparse

import (
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v6"
)

const drizzleStatementBreakpoint = "--> statement-breakpoint"

// ParsedStatement biểu diễn một câu lệnh SQL đã phân tích AST kèm tọa độ gốc trong tệp.
type ParsedStatement struct {
	Index       int
	Stmt        *pg_query.Node
	StartOffset int
	EndOffset   int
	Line        int
	Column      int
}

// ParseOutput là kết quả phân tích trọn vẹn một tệp SQL PostgreSQL / Drizzle.
type ParseOutput struct {
	PGVersion       int32
	Statements      []ParsedStatement
	BreakpointCount int
}

type byteSpan struct {
	start int
	end   int
}

// ParseSQL phân tích chuỗi SQL (hỗ trợ đầy đủ --> statement-breakpoint của Drizzle có hoặc không có ';')
// thành danh sách câu lệnh AST PostgreSQL 17.7 giữ nguyên tọa độ Line/Column/ByteOffset gốc.
func ParseSQL(sqlText string) (*ParseOutput, error) {
	scanRes, err := ScanProto(sqlText)
	if err != nil {
		return nil, err
	}
	idx := newLineIndex(sqlText)
	breakpoints, codeSpans := classifyScanTokens(sqlText, scanRes)
	chunks := splitChunksByBreakpoints(len(sqlText), breakpoints)

	out := &ParseOutput{
		PGVersion:       scanRes.GetVersion(),
		Statements:      make([]ParsedStatement, 0),
		BreakpointCount: len(breakpoints),
	}
	for _, chunk := range chunks {
		if !hasSpanInRange(codeSpans, chunk.start, chunk.end) {
			continue
		}
		if err := parseChunkIntoOutput(sqlText, idx, chunk, codeSpans, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func classifyScanTokens(sqlText string, scanRes *pg_query.ScanResult) ([]byteSpan, []byteSpan) {
	var breakpoints []byteSpan
	var codeSpans []byteSpan
	for _, tok := range scanRes.GetTokens() {
		start, end, ok := tokenByteRange(tok, len(sqlText))
		if !ok {
			continue
		}
		kind := tok.GetToken()
		if kind == pg_query.Token_SQL_COMMENT {
			if strings.TrimSpace(sqlText[start:end]) == drizzleStatementBreakpoint {
				breakpoints = append(breakpoints, byteSpan{start: start, end: end})
			}
			continue
		}
		if kind == pg_query.Token_C_COMMENT || kind == pg_query.Token_ASCII_59 {
			continue
		}
		codeSpans = append(codeSpans, byteSpan{start: start, end: end})
	}
	return breakpoints, codeSpans
}

func splitChunksByBreakpoints(totalLen int, breakpoints []byteSpan) []byteSpan {
	if len(breakpoints) == 0 {
		return []byteSpan{{start: 0, end: totalLen}}
	}
	chunks := make([]byteSpan, 0, len(breakpoints)+1)
	cursor := 0
	for _, bp := range breakpoints {
		if bp.start > cursor {
			chunks = append(chunks, byteSpan{start: cursor, end: bp.start})
		}
		cursor = bp.end
	}
	if cursor < totalLen {
		chunks = append(chunks, byteSpan{start: cursor, end: totalLen})
	}
	return chunks
}

func parseChunkIntoOutput(sqlText string, idx lineIndex, chunk byteSpan, codeSpans []byteSpan, out *ParseOutput) error {
	chunkText := sqlText[chunk.start:chunk.end]
	tree, err := ParseProto(chunkText)
	if err != nil {
		return remapRawParseError(err, sqlText, idx, chunk.start, chunk.end)
	}
	if tree.GetVersion() != 0 {
		out.PGVersion = tree.GetVersion()
	}
	for _, rawStmt := range tree.GetStmts() {
		if rawStmt.GetStmt() == nil {
			continue
		}
		rawStart, rawEnd := rawStmtAbsoluteRange(chunk, rawStmt)
		startOff, endOff := tightenStatementSpan(codeSpans, rawStart, rawEnd)
		line, col := idx.lineColAtByte(sqlText, startOff)
		out.Statements = append(out.Statements, ParsedStatement{
			Index:       len(out.Statements),
			Stmt:        rawStmt.GetStmt(),
			StartOffset: startOff,
			EndOffset:   endOff,
			Line:        line,
			Column:      col,
		})
	}
	return nil
}

func rawStmtAbsoluteRange(chunk byteSpan, rawStmt *pg_query.RawStmt) (int, int) {
	chunkLen := chunk.end - chunk.start
	relStart := int(rawStmt.GetStmtLocation())
	if relStart < 0 {
		relStart = 0
	}
	if relStart > chunkLen {
		relStart = chunkLen
	}
	relLen := int(rawStmt.GetStmtLen())
	relEnd := chunkLen
	if relLen > 0 && relStart+relLen <= chunkLen {
		relEnd = relStart + relLen
	}
	return chunk.start + relStart, chunk.start + relEnd
}

func hasSpanInRange(spans []byteSpan, start, end int) bool {
	for _, sp := range spans {
		if sp.start >= end {
			return false
		}
		if sp.end > start {
			return true
		}
	}
	return false
}

func tightenStatementSpan(codeSpans []byteSpan, absStart, absEnd int) (int, int) {
	first, last := -1, -1
	for _, sp := range codeSpans {
		if sp.start >= absEnd {
			break
		}
		if sp.end <= absStart {
			continue
		}
		if first < 0 {
			first = sp.start
		}
		last = sp.end
	}
	if first >= 0 && last >= first {
		return first, last
	}
	return absStart, absEnd
}
