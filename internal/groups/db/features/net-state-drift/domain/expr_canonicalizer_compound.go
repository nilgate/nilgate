package domain

import (
	"encoding/json"
	"strings"
)

func canonicalizeArrayDefault(s string) (string, bool) {
	if s == "'{}'" || s == "'[]'" {
		return "'{}'", true
	}
	if len(s) >= 7 && strings.EqualFold(s[:6], "ARRAY[") && s[len(s)-1] == ']' {
		inner := strings.TrimSpace(s[6 : len(s)-1])
		if inner == "" {
			return "'{}'", true
		}
		vals, ok := parseSQLArrayElements(inner)
		if !ok {
			return "", false
		}
		return formatCanonicalPGArray(vals), true
	}
	if raw, ok := unquoteSQLString(s); ok && len(raw) >= 2 && raw[0] == '{' && raw[len(raw)-1] == '}' {
		body := strings.TrimSpace(raw[1 : len(raw)-1])
		if body == "" {
			return "'{}'", true
		}
		vals, ok := parsePGArrayBraceLiteral(body)
		if !ok {
			return "", false
		}
		return formatCanonicalPGArray(vals), true
	}
	return "", false
}

func parseSQLArrayElements(inner string) ([]string, bool) {
	parts := splitTopLevelComma(inner)
	vals := make([]string, 0, len(parts))
	for _, rawEl := range parts {
		el := stripBalancedOuterParens(strings.TrimSpace(rawEl))
		if lhs, _, hasCast := splitTopLevelCast(el); hasCast {
			el = stripBalancedOuterParens(strings.TrimSpace(lhs))
		}
		if str, ok := unquoteSQLString(el); ok {
			vals = append(vals, str)
		} else if num, ok := canonicalizeNumericDefault(el); ok {
			vals = append(vals, num)
		} else if b, ok := parseBoolDefaultLiteral(el); ok {
			vals = append(vals, b)
		} else {
			return nil, false
		}
	}
	return vals, true
}

func parsePGArrayBraceLiteral(body string) ([]string, bool) {
	var vals []string
	for i := 0; i < len(body); {
		for i < len(body) && body[i] == ' ' {
			i++
		}
		if i >= len(body) {
			break
		}
		if body[i] == '{' {
			return nil, false
		}
		val, next, ok := readPGArrayToken(body, i)
		if !ok {
			return nil, false
		}
		vals = append(vals, val)
		i = next
	}
	return vals, len(vals) > 0
}

func readPGArrayToken(body string, start int) (string, int, bool) {
	var b strings.Builder
	if body[start] == '"' {
		for i := start + 1; i < len(body); i++ {
			if body[i] == '\\' && i+1 < len(body) {
				i++
				b.WriteByte(body[i])
				continue
			}
			if body[i] == '"' {
				next := skipCommaAfterToken(body, i+1)
				return b.String(), next, next >= 0
			}
			b.WriteByte(body[i])
		}
		return "", -1, false
	}
	i := start
	for i < len(body) && body[i] != ',' {
		if body[i] == '{' || body[i] == '}' || body[i] == '"' {
			return "", -1, false
		}
		b.WriteByte(body[i])
		i++
	}
	if i < len(body) && body[i] == ',' {
		i++
	}
	return strings.TrimSpace(b.String()), i, true
}

func skipCommaAfterToken(body string, i int) int {
	for i < len(body) && body[i] == ' ' {
		i++
	}
	if i == len(body) {
		return i
	}
	if body[i] == ',' {
		return i + 1
	}
	return -1
}

func splitTopLevelComma(s string) []string {
	var parts []string
	start, depth, inQuote := 0, 0, false
	for i := 0; i < len(s); i++ {
		if inQuote {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inQuote = false
				}
			}
			continue
		}
		switch s[i] {
		case '\'':
			inQuote = true
		case '(', '[':
			depth++
		case ')', ']':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

func formatCanonicalPGArray(vals []string) string {
	quoted := make([]string, len(vals))
	for i, v := range vals {
		esc := strings.ReplaceAll(v, `\`, `\\`)
		esc = strings.ReplaceAll(esc, `"`, `\"`)
		quoted[i] = `"` + esc + `"`
	}
	return quoteSQLString("{" + strings.Join(quoted, ",") + "}")
}

func canonicalizeJSONDefault(s string) (string, bool) {
	raw, ok := unquoteSQLString(s)
	if !ok || !json.Valid([]byte(raw)) {
		return "", false
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return "", false
	}
	encoded, err := json.Marshal(val)
	if err != nil {
		return "", false
	}
	return quoteSQLString(string(encoded)), true
}

func unquoteSQLString(s string) (string, bool) {
	if len(s) < 2 || s[0] != '\'' || s[len(s)-1] != '\'' {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(s) - 2)
	for i := 1; i < len(s)-1; i++ {
		if s[i] == '\'' {
			if i+1 < len(s)-1 && s[i+1] == '\'' {
				b.WriteByte('\'')
				i++
				continue
			}
			return "", false
		}
		b.WriteByte(s[i])
	}
	return b.String(), true
}

func quoteSQLString(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}
