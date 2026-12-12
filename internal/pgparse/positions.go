package pgparse

import (
	"errors"
	"sort"
	"unicode/utf8"
)

// lineIndex lưu vị trí byte đầu dòng (0-based) cho từng dòng (1-based) trong chuỗi SQL gốc.
type lineIndex struct {
	starts []int
}

func newLineIndex(s string) lineIndex {
	starts := []int{0}
	for i := range len(s) {
		if s[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return lineIndex{starts: starts}
}

// lineColAtByte chuyển byte offset (0-based) sang tọa độ (Line 1-based, Column 1-based theo rune UTF-8).
func (idx lineIndex) lineColAtByte(s string, byteOffset int) (int, int) {
	if byteOffset < 0 {
		byteOffset = 0
	}
	if byteOffset > len(s) {
		byteOffset = len(s)
	}
	lineIdx := sort.Search(len(idx.starts), func(i int) bool {
		return idx.starts[i] > byteOffset
	}) - 1
	if lineIdx < 0 {
		lineIdx = 0
	}
	lineStart := idx.starts[lineIdx]
	col := utf8.RuneCountInString(s[lineStart:byteOffset]) + 1
	return lineIdx + 1, col
}

// runePosToByteOffset quy đổi vị trí rune 1-based (chuẩn cursorpos của PostgreSQL) sang byte offset 0-based.
func runePosToByteOffset(s string, oneBasedRune int) int {
	if oneBasedRune <= 1 {
		return 0
	}
	target := oneBasedRune - 1
	count := 0
	for bytePos := 0; bytePos < len(s); {
		if count == target {
			return bytePos
		}
		_, width := utf8.DecodeRuneInString(s[bytePos:])
		bytePos += width
		count++
	}
	return len(s)
}

// remapRawParseError quy đổi *RawParseError từ tọa độ cục bộ của đoạn chunk sang Line/Column/CursorPos gốc của fullSQL.
func remapRawParseError(err error, fullSQL string, idx lineIndex, chunkStart, chunkEnd int) error {
	var rawErr *RawParseError
	if !errors.As(err, &rawErr) {
		return err
	}
	if chunkStart < 0 {
		chunkStart = 0
	}
	if chunkEnd > len(fullSQL) {
		chunkEnd = len(fullSQL)
	}
	if chunkStart > chunkEnd {
		chunkStart = chunkEnd
	}
	chunkText := fullSQL[chunkStart:chunkEnd]
	relByte := runePosToByteOffset(chunkText, rawErr.CursorPos)
	if rawErr.CursorPos <= 0 && chunkStart > 0 {
		relByte = skipLeadingASCIIWhitespace(chunkText)
	}
	absByte := chunkStart + relByte
	line, col := idx.lineColAtByte(fullSQL, absByte)
	absCursor := utf8.RuneCountInString(fullSQL[:absByte]) + 1
	return &RawParseError{
		Line:       line,
		Column:     col,
		CursorPos:  absCursor,
		FuncName:   rawErr.FuncName,
		rawMessage: rawErr.rawMessage,
	}
}

func skipLeadingASCIIWhitespace(s string) int {
	for i := range len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			return i
		}
	}
	return 0
}
