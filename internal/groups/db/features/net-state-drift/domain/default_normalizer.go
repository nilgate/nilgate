package domain

import "strings"

// NormalizeDefaultExpr chuẩn hóa biểu thức DEFAULT PostgreSQL về dạng chính tắc phục vụ so khớp ngữ nghĩa.
func NormalizeDefaultExpr(raw string) string {
	s := stripSimpleDoubleQuotedIdents(collapseOutsideQuotes(strings.TrimSpace(raw)))
	if s == "" {
		return ""
	}
	s = stripBalancedOuterParens(s)

	if lhs, rhs, ok := splitTopLevelCast(s); ok {
		normLHS := stripBalancedOuterParens(strings.TrimSpace(lhs))
		normRHS := NormalizePGType(rhs).CanonicalType
		if strings.EqualFold(normLHS, "null") {
			return "NULL"
		}
		if normRHS == "boolean" {
			if b, ok := parseBoolDefaultLiteral(normLHS); ok {
				return b
			}
		}
		s = normLHS + "::" + normRHS
	}

	return canonicalizeKnownDefault(s)
}

// CanonicalizeColumnSpec chuẩn hóa trọn vẹn đặc tả một cột (bao gồm mở rộng serial và chuẩn hóa nextval).
func CanonicalizeColumnSpec(schema, table, colName, rawType string, notNull, hasDefault bool, rawDefault string) ColumnModel {
	col := NormalizePGIdentifier(colName)
	ti := NormalizePGType(rawType)
	canonType := CanonicalizeColumnType(ti.CanonicalType)
	canonDefault := ""
	if ti.IsSerial {
		notNull = true
		hasDefault = true
		canonDefault = BuildSerialDefault(schema, table, col)
	} else if hasDefault {
		canonDefault = CanonicalizeDefaultForType(canonType, rawDefault)
		if isIntegerType(canonType) {
			canonDefault = normalizeNextvalDefault(schema, canonDefault)
		}
	}
	return ColumnModel{
		Name:             col,
		CanonicalType:    canonType,
		NotNull:          notNull,
		HasDefault:       hasDefault,
		CanonicalDefault: canonDefault,
	}
}

func canonicalizeKnownDefault(s string) string {
	compactCall := strings.ToLower(strings.ReplaceAll(s, " ", ""))
	switch compactCall {
	case "true":
		return "true"
	case "false":
		return "false"
	case "null":
		return "NULL"
	case "current_timestamp", "current_timestamp()", "now()":
		return "now()"
	case "gen_random_uuid()":
		return "gen_random_uuid()"
	default:
		return s
	}
}

func parseBoolDefaultLiteral(s string) (string, bool) {
	switch strings.ToLower(s) {
	case "true", "'true'", "'t'":
		return "true", true
	case "false", "'false'", "'f'":
		return "false", true
	default:
		return "", false
	}
}

func collapseOutsideQuotes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inQuote := false
	pendingSpace := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote {
			b.WriteByte(ch)
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					b.WriteByte(s[i])
				} else {
					inQuote = false
				}
			}
			continue
		}
		if ch == '\'' {
			if pendingSpace && b.Len() > 0 {
				b.WriteByte(' ')
			}
			pendingSpace = false
			inQuote = true
			b.WriteByte(ch)
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			pendingSpace = true
			continue
		}
		if pendingSpace && b.Len() > 0 {
			b.WriteByte(' ')
		}
		pendingSpace = false
		b.WriteByte(ch)
	}
	return b.String()
}

func stripBalancedOuterParens(s string) string {
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' && wrapsWholeExpr(s) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func wrapsWholeExpr(s string) bool {
	depth := 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote {
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inQuote = false
				}
			}
			continue
		}
		switch ch {
		case '\'':
			inQuote = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 && i < len(s)-1 {
				return false
			}
		}
	}
	return depth == 0
}

func splitTopLevelCast(s string) (string, string, bool) {
	depth := 0
	inQuote := false
	lastCast := -1
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote {
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inQuote = false
				}
			}
			continue
		}
		switch ch {
		case '\'':
			inQuote = true
		case '(':
			depth++
		case ')':
			depth--
		case ':':
			if depth == 0 && i+1 < len(s) && s[i+1] == ':' {
				lastCast = i
				i++
			}
		}
	}
	if lastCast <= 0 || lastCast+2 >= len(s) {
		return "", "", false
	}
	return s[:lastCast], s[lastCast+2:], true
}

func normalizeNextvalDefault(schema, expr string) string {
	lower := strings.ToLower(expr)
	if !strings.HasPrefix(lower, "nextval(") || !strings.HasSuffix(expr, ")") {
		return expr
	}
	inner := stripBalancedOuterParens(strings.TrimSpace(expr[len("nextval(") : len(expr)-1]))
	if lhs, rhs, ok := splitTopLevelCast(inner); ok && strings.EqualFold(strings.TrimSpace(rhs), "regclass") {
		inner = stripBalancedOuterParens(strings.TrimSpace(lhs))
	}
	if len(inner) < 2 || inner[0] != '\'' || inner[len(inner)-1] != '\'' {
		return expr
	}
	rawSeq := strings.TrimSpace(inner[1 : len(inner)-1])
	if rawSeq == "" {
		return expr
	}
	if seqSchema, seqName, hasDot := strings.Cut(rawSeq, "."); hasDot {
		return "nextval('" + CanonicalSchemaName(seqSchema) + "." + NormalizePGIdentifier(seqName) + "'::regclass)"
	}
	return "nextval('" + CanonicalSchemaName(schema) + "." + NormalizePGIdentifier(rawSeq) + "'::regclass)"
}
