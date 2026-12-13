package domain

import "strings"

const maxPredicateTokens = 4096

type predTokKind int

const (
	tokEOF predTokKind = iota
	tokLParen
	tokRParen
	tokCast
	tokOp
	tokNumber
	tokString
	tokIdent
	tokOther
)

type predToken struct {
	kind  predTokKind
	text  string
	upper string
}

func tokenizePredicate(expr string) ([]predToken, bool) {
	var tokens []predToken
	n := len(expr)
	i := 0
	for i < n {
		if len(tokens) >= maxPredicateTokens {
			return nil, false
		}
		if next, skipped := skipWhitespaceAndComment(expr, i); skipped {
			if next < 0 {
				return nil, false
			}
			i = next
			continue
		}
		tok, next, ok := readNextPredicateToken(expr, i)
		if !ok {
			return nil, false
		}
		tokens = append(tokens, tok)
		i = next
	}
	tokens = append(tokens, predToken{kind: tokEOF})
	return tokens, true
}

func skipWhitespaceAndComment(s string, i int) (int, bool) {
	n := len(s)
	c := s[i]
	if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' {
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' || s[i] == '\f') {
			i++
		}
		return i, true
	}
	if c == '-' && i+1 < n && s[i+1] == '-' {
		i += 2
		for i < n && s[i] != '\n' {
			i++
		}
		return i, true
	}
	if c == '/' && i+1 < n && s[i+1] == '*' {
		depth := 1
		i += 2
		for i+1 < n && depth > 0 {
			if s[i] == '/' && s[i+1] == '*' {
				depth++
				i += 2
				continue
			}
			if s[i] == '*' && s[i+1] == '/' {
				depth--
				i += 2
				continue
			}
			i++
		}
		if depth != 0 {
			return -1, true
		}
		return i, true
	}
	return i, false
}

func readNextPredicateToken(s string, i int) (predToken, int, bool) {
	n := len(s)
	c := s[i]
	switch c {
	case '(':
		return predToken{kind: tokLParen, text: "("}, i + 1, true
	case ')':
		return predToken{kind: tokRParen, text: ")"}, i + 1, true
	case ':':
		if i+1 < n && s[i+1] == ':' {
			return predToken{kind: tokCast, text: "::"}, i + 2, true
		}
		return predToken{kind: tokOther, text: ":"}, i + 1, true
	case '=', '<', '>', '!':
		return readOperatorToken(s, i)
	case '\'':
		return readQuotedToken(s, i, '\'', tokString)
	case '"':
		return readQuotedToken(s, i, '"', tokIdent)
	}
	if c >= '0' && c <= '9' {
		return readNumberToken(s, i)
	}
	if isIdentStart(c) {
		j := i + 1
		for j < n && isIdentPart(s[j]) {
			j++
		}
		raw := s[i:j]
		return predToken{kind: tokIdent, text: raw, upper: strings.ToUpper(raw)}, j, true
	}
	return predToken{kind: tokOther, text: s[i : i+1]}, i + 1, true
}

func readOperatorToken(s string, i int) (predToken, int, bool) {
	if i+1 < len(s) {
		two := s[i : i+2]
		if two == "<>" || two == "!=" || two == "<=" || two == ">=" {
			return predToken{kind: tokOp, text: two}, i + 2, true
		}
	}
	if s[i] == '!' {
		return predToken{kind: tokOther, text: "!"}, i + 1, true
	}
	return predToken{kind: tokOp, text: s[i : i+1]}, i + 1, true
}

func readQuotedToken(s string, i int, quote byte, kind predTokKind) (predToken, int, bool) {
	var b strings.Builder
	j := i + 1
	n := len(s)
	for j < n {
		if s[j] == quote {
			if j+1 < n && s[j+1] == quote {
				b.WriteByte(quote)
				j += 2
				continue
			}
			val := b.String()
			return predToken{kind: kind, text: val, upper: strings.ToUpper(val)}, j + 1, true
		}
		b.WriteByte(s[j])
		j++
	}
	return predToken{}, i, false
}

func readNumberToken(s string, i int) (predToken, int, bool) {
	j := i
	n := len(s)
	hasDot := false
	for j < n {
		if s[j] >= '0' && s[j] <= '9' {
			j++
			continue
		}
		if s[j] == '.' && !hasDot && j+1 < n && s[j+1] >= '0' && s[j+1] <= '9' {
			hasDot = true
			j++
			continue
		}
		break
	}
	return predToken{kind: tokNumber, text: s[i:j]}, j, true
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9') || c == '$'
}
