package domain

import "strings"

// CanonicalizeColumnType chuẩn hóa kiểu cột trong ngữ cảnh cột (gỡ tiền tố schema mặc định public.).
func CanonicalizeColumnType(rawOrCanonType string) string {
	canon := NormalizePGType(rawOrCanonType).CanonicalType
	return strings.TrimPrefix(canon, "public.")
}

// CanonicalizeDefaultForType chuẩn hóa biểu thức DEFAULT theo ngữ cảnh kiểu cột PostgreSQL.
func CanonicalizeDefaultForType(canonColType, rawDefault string) string {
	colType := CanonicalizeColumnType(canonColType)
	s := NormalizeDefaultExpr(rawDefault)
	if s == "" || s == "NULL" {
		return s
	}
	for range 4 {
		s = stripBalancedOuterParens(strings.TrimSpace(s))
		lhs, rhs, ok := splitTopLevelCast(s)
		if !ok || !isRedundantCastForColumn(colType, CanonicalizeColumnType(rhs)) {
			break
		}
		s = stripBalancedOuterParens(strings.TrimSpace(lhs))
	}
	s = canonicalizeExtraKnownDefault(s)
	switch {
	case colType == "boolean":
		if b, ok := parseBoolDefaultLiteral(s); ok {
			return b
		}
	case isNumericPGType(colType):
		if num, ok := canonicalizeNumericDefault(s); ok {
			return num
		}
	case strings.HasSuffix(colType, "[]"):
		if arr, ok := canonicalizeArrayDefault(s); ok {
			return arr
		}
	case colType == "json" || colType == "jsonb":
		if js, ok := canonicalizeJSONDefault(s); ok {
			return js
		}
	}
	return s
}

func stripSimpleDoubleQuotedIdents(s string) string {
	if !strings.ContainsRune(s, '"') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	inSingle := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inSingle {
			b.WriteByte(ch)
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					b.WriteByte(s[i])
				} else {
					inSingle = false
				}
			}
			continue
		}
		if ch == '\'' {
			inSingle = true
			b.WriteByte(ch)
			continue
		}
		if ch == '"' {
			end := strings.IndexByte(s[i+1:], '"')
			if end > 0 && isSimpleLowerIdent(s[i+1:i+1+end]) {
				b.WriteString(s[i+1 : i+1+end])
				i += end + 1
				continue
			}
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func foldUnquotedSQLCase(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case inSingle:
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					b.WriteByte(ch)
					i++
					ch = s[i]
				} else {
					inSingle = false
				}
			}
		case inDouble:
			if ch == '"' {
				if i+1 < len(s) && s[i+1] == '"' {
					b.WriteByte(ch)
					i++
					ch = s[i]
				} else {
					inDouble = false
				}
			}
		case ch == '\'':
			inSingle = true
		case ch == '"':
			inDouble = true
		case ch >= 'A' && ch <= 'Z':
			ch += 'a' - 'A'
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func isSimpleLowerIdent(id string) bool {
	for i := 0; i < len(id); i++ {
		c := id[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLower && c != '_' {
			return false
		}
		if !isLower && !isDigit && c != '_' {
			return false
		}
	}
	return len(id) > 0
}

func isRedundantCastForColumn(colType, castType string) bool {
	if colType == "" || castType == "" {
		return false
	}
	if strings.EqualFold(colType, castType) {
		return true
	}
	if isStringPGType(colType) && isStringPGType(castType) {
		return true
	}
	if isNumericPGType(colType) && isNumericPGType(castType) {
		return true
	}
	if (colType == "json" || colType == "jsonb") && (castType == "json" || castType == "jsonb") {
		return true
	}
	if strings.HasSuffix(colType, "[]") && strings.HasSuffix(castType, "[]") {
		return isRedundantCastForColumn(strings.TrimSuffix(colType, "[]"), strings.TrimSuffix(castType, "[]"))
	}
	return false
}

func isStringPGType(t string) bool {
	return t == "text" || t == "character varying" || strings.HasPrefix(t, "character varying(") ||
		t == "character" || strings.HasPrefix(t, "character(") || t == "bpchar" || strings.HasPrefix(t, "bpchar(")
}

func isNumericPGType(t string) bool {
	return t == "smallint" || t == "integer" || t == "bigint" ||
		t == "real" || t == "double precision" || t == "numeric" || strings.HasPrefix(t, "numeric(")
}

func canonicalizeExtraKnownDefault(s string) string {
	switch strings.ToLower(strings.ReplaceAll(s, " ", "")) {
	case "now()", "current_timestamp", "current_timestamp()", "transaction_timestamp()":
		return "now()"
	case "current_date":
		return "current_date"
	case "current_time":
		return "current_time"
	case "localtime":
		return "localtime"
	case "localtimestamp":
		return "localtimestamp"
	case "gen_random_uuid()":
		return "gen_random_uuid()"
	default:
		return s
	}
}

func canonicalizeNumericDefault(s string) (string, bool) {
	cand := stripBalancedOuterParens(strings.TrimSpace(s))
	if inner, ok := unquoteSQLString(cand); ok {
		cand = strings.TrimSpace(inner)
	}
	if cand == "" {
		return "", false
	}
	neg := false
	if cand[0] == '-' || cand[0] == '+' {
		neg = cand[0] == '-'
		cand = strings.TrimSpace(cand[1:])
	}
	intPart, fracPart, ok := splitDecimalDigits(cand)
	if !ok {
		return "", false
	}
	intPart = strings.TrimLeft(intPart, "0")
	if intPart == "" {
		intPart = "0"
	}
	fracPart = strings.TrimRight(fracPart, "0")
	out := intPart
	if fracPart != "" {
		out += "." + fracPart
	}
	if neg && out != "0" {
		return "-" + out, true
	}
	return out, true
}

func splitDecimalDigits(s string) (string, string, bool) {
	if s == "" {
		return "", "", false
	}
	dotIdx := strings.IndexByte(s, '.')
	intPart, fracPart := s, ""
	if dotIdx >= 0 {
		intPart, fracPart = s[:dotIdx], s[dotIdx+1:]
		if strings.IndexByte(fracPart, '.') >= 0 || (intPart == "" && fracPart == "") {
			return "", "", false
		}
	}
	if !allASCIIDigits(intPart) || !allASCIIDigits(fracPart) {
		return "", "", false
	}
	return intPart, fracPart, true
}

func allASCIIDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
