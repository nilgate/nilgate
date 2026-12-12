package domain

import "strings"

// PGTypeInfo chứa kiểu PostgreSQL đã chuẩn hóa kèm cờ nhận diện họ kiểu serial.
type PGTypeInfo struct {
	CanonicalType  string
	IsSerial       bool
	ImpliesNotNull bool
}

var pgInternalArrayTypes = map[string]bool{
	"int2": true, "int4": true, "int8": true, "bool": true, "float4": true, "float8": true,
	"numeric": true, "text": true, "varchar": true, "bpchar": true, "bytea": true, "uuid": true,
	"json": true, "jsonb": true, "date": true, "timestamp": true, "timestamptz": true,
	"time": true, "timetz": true, "inet": true, "cidr": true, "macaddr": true, "bit": true, "varbit": true,
}

// NormalizePGType chuẩn hóa bí danh kiểu PostgreSQL (kể cả mảng, tham số độ dài và pg_catalog.*).
func NormalizePGType(raw string) PGTypeInfo {
	s := collapseWhitespace(raw)
	if s == "" {
		return PGTypeInfo{}
	}
	s = stripPGCatalogPrefix(s)
	baseRaw, dims := extractArrayDimensions(s)
	lower := strings.ToLower(strings.TrimSpace(baseRaw))

	if strings.HasPrefix(lower, "_") && pgInternalArrayTypes[lower[1:]] {
		lower = lower[1:]
		baseRaw = lower
		dims++
	}

	baseKey, mod := splitPGTypeAndModifier(lower)
	info := mapBasePGType(baseKey, mod, dims, baseRaw)
	if dims > 0 {
		info.CanonicalType += strings.Repeat("[]", dims)
	}
	return info
}

// BuildSerialDefault dựng biểu thức DEFAULT nextval chuẩn hóa cho cột serial.
func BuildSerialDefault(schema, table, col string) string {
	seq := CanonicalTableKey(schema, table) + "_" + NormalizePGIdentifier(col) + "_seq"
	return "nextval('" + seq + "'::regclass)"
}

func stripPGCatalogPrefix(s string) string {
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "pg_catalog."):
		return strings.TrimSpace(s[len("pg_catalog."):])
	case strings.HasPrefix(lower, `"pg_catalog".`):
		return strings.TrimSpace(s[len(`"pg_catalog".`):])
	default:
		return s
	}
}

func extractArrayDimensions(s string) (string, int) {
	dims := 0
	for {
		trimmed := strings.TrimSpace(s)
		if strings.HasSuffix(trimmed, "]") {
			openIdx := strings.LastIndexByte(trimmed, '[')
			if openIdx >= 0 && isOptionalArrayBound(strings.TrimSpace(trimmed[openIdx+1:len(trimmed)-1])) {
				dims++
				s = trimmed[:openIdx]
				continue
			}
		}
		lower := strings.ToLower(trimmed)
		if strings.HasSuffix(lower, " array") {
			dims++
			s = trimmed[:len(trimmed)-len(" array")]
			continue
		}
		return trimmed, dims
	}
}

func splitPGTypeAndModifier(lower string) (string, string) {
	openIdx := strings.IndexByte(lower, '(')
	closeIdx := strings.IndexByte(lower, ')')
	if openIdx < 0 || closeIdx <= openIdx {
		return lower, ""
	}
	before := strings.TrimSpace(lower[:openIdx])
	after := strings.TrimSpace(lower[closeIdx+1:])
	modParts := strings.Split(lower[openIdx+1:closeIdx], ",")
	for i := range modParts {
		modParts[i] = strings.TrimSpace(modParts[i])
	}
	mod := "(" + strings.Join(modParts, ",") + ")"
	if after != "" {
		return before + " " + after, mod
	}
	return before, mod
}

func mapBasePGType(baseKey, mod string, dims int, baseRaw string) PGTypeInfo {
	if dims == 0 && mod == "" {
		switch baseKey {
		case "serial", "serial4":
			return PGTypeInfo{CanonicalType: "integer", IsSerial: true, ImpliesNotNull: true}
		case "bigserial", "serial8":
			return PGTypeInfo{CanonicalType: "bigint", IsSerial: true, ImpliesNotNull: true}
		case "smallserial", "serial2":
			return PGTypeInfo{CanonicalType: "smallint", IsSerial: true, ImpliesNotNull: true}
		}
	}
	if mapped, ok := canonicalBuiltInTypeName(baseKey, mod); ok {
		return PGTypeInfo{CanonicalType: mapped}
	}
	if mod == "" {
		return PGTypeInfo{CanonicalType: normalizeQualifiedTypeName(baseRaw)}
	}
	return PGTypeInfo{CanonicalType: baseKey + mod}
}

func canonicalBuiltInTypeName(baseKey, mod string) (string, bool) {
	switch baseKey {
	case "int", "int4", "integer":
		return "integer", true
	case "int8", "bigint":
		return "bigint", true
	case "int2", "smallint":
		return "smallint", true
	case "bool", "boolean":
		return "boolean", true
	case "float8", "double precision":
		return "double precision", true
	case "float4", "real":
		return "real", true
	case "decimal", "numeric":
		return "numeric" + mod, true
	case "varchar", "character varying":
		return "character varying" + mod, true
	case "char", "character":
		if mod == "" {
			return "character(1)", true
		}
		return "character" + mod, true
	case "bpchar":
		if mod != "" {
			return "character" + mod, true
		}
		return "bpchar", true
	case "varbit", "bit varying":
		return "bit varying" + mod, true
	case "timestamptz", "timestamp with time zone":
		return "timestamp" + mod + " with time zone", true
	case "timestamp", "timestamp without time zone":
		return "timestamp" + mod + " without time zone", true
	case "timetz", "time with time zone":
		return "time" + mod + " with time zone", true
	case "time", "time without time zone":
		return "time" + mod + " without time zone", true
	default:
		return "", false
	}
}

func normalizeQualifiedTypeName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	inQuote := false
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == '"' {
			inQuote = !inQuote
		} else if trimmed[i] == '.' && !inQuote {
			return NormalizePGIdentifier(trimmed[:i]) + "." + NormalizePGIdentifier(trimmed[i+1:])
		}
	}
	return NormalizePGIdentifier(trimmed)
}

func isOptionalArrayBound(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func collapseWhitespace(raw string) string {
	return strings.Join(strings.Fields(raw), " ")
}
