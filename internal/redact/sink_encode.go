package redact

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	reDangerousScheme = regexp.MustCompile(`(?i)\b(?:javascript|vbscript|data)\s*:`)
	markdownReplacer  = strings.NewReplacer(
		"\r\n", " ",
		"\r", " ",
		"\n", " ",
		"\\", "\\\\",
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"@", "&#64;",
		"`", "\\`",
		"[", "\\[",
		"]", "\\]",
		"(", "\\(",
		")", "\\)",
		"|", "\\|",
	)
)

// EncodeText loại bỏ toàn bộ chuỗi thoát ANSI CSI, OSC (7-bit và 8-bit C1, kể cả chưa đóng),
// DCS/APC/PM/SOS, ký tự điều khiển C0/C1 và ký tự điều khiển hướng BiDi; chỉ giữ UTF-8 in được, \n và \t.
func EncodeText(s string) string {
	stripped := stripTerminalEscapes(s)
	var b strings.Builder
	b.Grow(len(stripped))
	for _, r := range stripped {
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if isBlockedControlOrBiDi(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// EncodeMarkdown mã hóa chuỗi không tin cậy trước khi đưa vào bảng/bình luận Markdown:
// cắt ký tự điều khiển, trung hòa scheme javascript:/vbscript:/data:, thoát \, HTML, @mention và ký tự bảng/liên kết.
func EncodeMarkdown(s string) string {
	clean := EncodeText(s)
	clean = reDangerousScheme.ReplaceAllString(clean, "[blocked-uri]:")
	return markdownReplacer.Replace(clean)
}

// EncodeJSONText đảm bảo chuỗi sạch ký tự điều khiển nguy hiểm trước khi tuần tự hóa JSON/SARIF.
func EncodeJSONText(s string) string {
	return EncodeText(s)
}

func stripTerminalEscapes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			i = skipEscapeSequence(s, i)
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x9b || (r == utf8.RuneError && size == 1 && s[i] == 0x9b) {
			i = skipCSISequence(s, i+size)
			continue
		}
		if isC1StringIntroducer(r) || (r == utf8.RuneError && size == 1 && isC1StringIntroducer(rune(s[i]))) {
			i = skipStringTerminatedSequence(s, i+size)
			continue
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	return b.String()
}

func isC1StringIntroducer(r rune) bool {
	return r == 0x9d || r == 0x90 || r == 0x98 || r == 0x9e || r == 0x9f
}

func skipEscapeSequence(s string, i int) int {
	n := len(s)
	if i+1 >= n {
		return n
	}
	next := s[i+1]
	switch next {
	case '[': // CSI: ESC [ params intermediates final (hoặc đến cuối dòng nếu chưa đóng)
		return skipCSISequence(s, i+2)
	case ']', 'P', '_', '^', 'X': // OSC / DCS / APC / PM / SOS (đã đóng bằng BEL/ST hoặc chưa đóng tới cuối dòng)
		return skipStringTerminatedSequence(s, i+2)
	default:
		if next >= '@' && next <= '_' {
			return i + 2
		}
		return i + 1
	}
}

func skipCSISequence(s string, i int) int {
	n := len(s)
	for i < n && s[i] != '\n' {
		b := s[i]
		i++
		if b >= 0x40 && b <= 0x7e {
			return i
		}
	}
	return i
}

func skipStringTerminatedSequence(s string, i int) int {
	n := len(s)
	for i < n && s[i] != '\n' {
		if s[i] == 0x07 {
			return i + 1
		}
		if s[i] == 0x1b && i+1 < n && s[i+1] == '\\' {
			return i + 2
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x9c || (r == utf8.RuneError && size == 1 && s[i] == 0x9c) {
			return i + size
		}
		i += size
	}
	return i
}

func isBlockedControlOrBiDi(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	switch {
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0x200e || r == 0x200f || r == 0x061c:
		return true
	default:
		return false
	}
}
