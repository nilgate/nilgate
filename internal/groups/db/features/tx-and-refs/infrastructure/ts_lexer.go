package infrastructure

import "strings"

type tsTokKind uint8

const (
	tokIdent tsTokKind = iota
	tokString
	tokTemplateNoSub
	tokTemplateHead
	tokTemplateMiddle
	tokTemplateTail
	tokNumber
	tokPunct
)

type tsToken struct {
	Kind  tsTokKind
	Text  string
	Value string
	Line  int
	Col   int
}

type tsLexer struct {
	src        string
	pos        int
	line       int
	col        int
	braceStack []int
	tokens     []tsToken
}

func lexTypeScript(src string) []tsToken {
	l := &tsLexer{src: src, line: 1, col: 1}
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			l.advance()
		} else if ch == '/' && l.peek(1) == '/' {
			l.skipLineComment()
		} else if ch == '/' && l.peek(1) == '*' {
			l.skipBlockComment()
		} else if ch == '\'' || ch == '"' {
			l.scanString(ch)
		} else if ch == '`' {
			l.scanTemplate(true)
		} else if ch == '/' && l.canStartRegex() {
			l.scanRegex()
		} else if isTSIdentStart(ch) {
			l.scanIdent()
		} else if ch >= '0' && ch <= '9' {
			l.scanNumber()
		} else {
			l.scanPunct()
		}
	}
	return l.tokens
}

func (l *tsLexer) peek(offset int) byte {
	if l.pos+offset >= len(l.src) {
		return 0
	}
	return l.src[l.pos+offset]
}

func (l *tsLexer) advance() byte {
	ch := l.src[l.pos]
	l.pos++
	if ch == '\n' {
		l.line++
		l.col = 1
	} else {
		l.col++
	}
	return ch
}

func (l *tsLexer) skipLineComment() {
	for l.pos < len(l.src) && l.src[l.pos] != '\n' {
		l.advance()
	}
}

func (l *tsLexer) skipBlockComment() {
	l.advance()
	l.advance()
	for l.pos < len(l.src) {
		if l.src[l.pos] == '*' && l.peek(1) == '/' {
			l.advance()
			l.advance()
			return
		}
		l.advance()
	}
}

func (l *tsLexer) scanString(quote byte) {
	line, col := l.line, l.col
	l.advance()
	var b strings.Builder
	for l.pos < len(l.src) {
		ch := l.advance()
		if ch == '\\' && l.pos < len(l.src) {
			b.WriteByte(l.advance())
			continue
		}
		if ch == quote || ch == '\n' {
			break
		}
		b.WriteByte(ch)
	}
	val := b.String()
	l.tokens = append(l.tokens, tsToken{Kind: tokString, Text: val, Value: val, Line: line, Col: col})
}

func (l *tsLexer) scanTemplate(isHead bool) {
	line, col := l.line, l.col
	l.advance() // tiêu thụ '`' hoặc '}'
	var b strings.Builder
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		if ch == '\\' && l.pos+1 < len(l.src) {
			l.advance()
			b.WriteByte(l.advance())
			continue
		}
		if ch == '`' {
			l.advance()
			kind := tokTemplateTail
			if isHead {
				kind = tokTemplateNoSub
			}
			l.tokens = append(l.tokens, tsToken{Kind: kind, Value: b.String(), Line: line, Col: col})
			return
		}
		if ch == '$' && l.peek(1) == '{' {
			l.advance()
			l.advance()
			kind := tokTemplateMiddle
			if isHead {
				kind = tokTemplateHead
			}
			l.braceStack = append(l.braceStack, 0)
			l.tokens = append(l.tokens, tsToken{Kind: kind, Value: b.String(), Line: line, Col: col})
			return
		}
		b.WriteByte(l.advance())
	}
	kind := tokTemplateTail
	if isHead {
		kind = tokTemplateNoSub
	}
	l.tokens = append(l.tokens, tsToken{Kind: kind, Value: b.String(), Line: line, Col: col})
}

func (l *tsLexer) scanRegex() {
	line, col := l.line, l.col
	l.advance()
	inClass := false
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		if ch == '\n' {
			break
		}
		l.advance()
		if ch == '\\' && l.pos < len(l.src) {
			l.advance()
			continue
		}
		if ch == '[' {
			inClass = true
		} else if ch == ']' {
			inClass = false
		} else if ch == '/' && !inClass {
			for l.pos < len(l.src) && isTSIdentPart(l.src[l.pos]) {
				l.advance()
			}
			break
		}
	}
	l.tokens = append(l.tokens, tsToken{Kind: tokPunct, Text: "/re/", Line: line, Col: col})
}

func (l *tsLexer) scanIdent() {
	line, col, start := l.line, l.col, l.pos
	for l.pos < len(l.src) && isTSIdentPart(l.src[l.pos]) {
		l.advance()
	}
	txt := l.src[start:l.pos]
	l.tokens = append(l.tokens, tsToken{Kind: tokIdent, Text: txt, Line: line, Col: col})
}

func (l *tsLexer) scanNumber() {
	line, col, start := l.line, l.col, l.pos
	for l.pos < len(l.src) && (isTSIdentPart(l.src[l.pos]) || l.src[l.pos] == '.') {
		l.advance()
	}
	l.tokens = append(l.tokens, tsToken{Kind: tokNumber, Text: l.src[start:l.pos], Line: line, Col: col})
}

func (l *tsLexer) scanPunct() {
	line, col, ch := l.line, l.col, l.src[l.pos]
	if ch == '{' && len(l.braceStack) > 0 {
		l.braceStack[len(l.braceStack)-1]++
	} else if ch == '}' && len(l.braceStack) > 0 {
		top := len(l.braceStack) - 1
		if l.braceStack[top] == 0 {
			l.braceStack = l.braceStack[:top]
			l.scanTemplate(false)
			return
		}
		l.braceStack[top]--
	}
	if ch == '=' && l.peek(1) == '>' {
		l.advance()
		l.advance()
		l.tokens = append(l.tokens, tsToken{Kind: tokPunct, Text: "=>", Line: line, Col: col})
		return
	}
	l.advance()
	l.tokens = append(l.tokens, tsToken{Kind: tokPunct, Text: string(ch), Line: line, Col: col})
}

func (l *tsLexer) canStartRegex() bool {
	if len(l.tokens) == 0 {
		return true
	}
	prev := l.tokens[len(l.tokens)-1]
	if prev.Kind == tokPunct {
		return prev.Text != ")" && prev.Text != "]" && prev.Text != "}" && prev.Text != "/re/"
	}
	if prev.Kind == tokIdent {
		switch prev.Text {
		case "return", "case", "throw", "typeof", "void", "in", "of", "new", "delete", "await", "yield":
			return true
		}
	}
	return false
}

func isTSIdentStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || ch == '$'
}

func isTSIdentPart(ch byte) bool {
	return isTSIdentStart(ch) || (ch >= '0' && ch <= '9')
}
