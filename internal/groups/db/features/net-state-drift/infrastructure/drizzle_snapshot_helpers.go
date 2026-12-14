package infrastructure

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
)

// SnapshotMapperErrorKind phân loại lỗi chuyển đổi snapshot Drizzle sang SchemaModel (0% raw JSON/PII).
type SnapshotMapperErrorKind string

const (
	ErrSnapshotInvalidJSON        SnapshotMapperErrorKind = "snapshot_invalid_json"
	ErrUnsupportedSnapshotVersion SnapshotMapperErrorKind = "unsupported_snapshot_version"
	ErrUnsupportedSnapshotDialect SnapshotMapperErrorKind = "unsupported_snapshot_dialect"
)

// SnapshotMapperError là lỗi có cấu trúc an toàn không chứa payload gốc theo BR-012 / BR-020.
type SnapshotMapperError struct {
	Kind  SnapshotMapperErrorKind
	File  string
	Token string
}

// Error trả thông điệp lỗi cấu trúc ngắn gọn (0% literal SQL/JSON/PII).
func (e *SnapshotMapperError) Error() string {
	return fmt.Sprintf("snapshot_mapper_error[%s] file=%q token=%q", e.Kind, e.File, e.Token)
}

func ensureTableInModel(model *domain.SchemaModel, schema, table string) *domain.TableModel {
	key := domain.CanonicalTableKey(schema, table)
	if tbl, ok := model.Tables[key]; ok {
		return tbl
	}
	tbl := domain.NewTableModel(schema, table)
	model.Tables[key] = tbl
	return tbl
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func decodeSnapshotDefault(raw json.RawMessage) (bool, string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false, "", nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return false, "", err
	}
	switch v := val.(type) {
	case nil:
		return false, "", nil
	case string:
		return true, v, nil
	case json.Number:
		return true, v.String(), nil
	case bool:
		if v {
			return true, "true", nil
		}
		return true, "false", nil
	case []any, map[string]any:
		encoded, err := json.Marshal(v)
		if err != nil {
			return false, "", err
		}
		return true, "'" + strings.ReplaceAll(string(encoded), "'", "''") + "'", nil
	default:
		return false, "", fmt.Errorf("unsupported default json type")
	}
}

func decodeSnapshotIdentity(raw json.RawMessage) (bool, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		return false, false
	}
	var obj struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(trimmed, &obj); err == nil {
		return true, strings.EqualFold(strings.TrimSpace(obj.Type), "always")
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return strings.TrimSpace(s) != "", strings.EqualFold(strings.TrimSpace(s), "always")
	}
	return true, false
}

func decodeEnumValuesOrdered(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return []string{}, nil
	}
	if trimmed[0] == '[' {
		var vals []string
		if err := json.Unmarshal(trimmed, &vals); err != nil {
			return nil, err
		}
		return vals, nil
	}
	if trimmed[0] != '{' {
		return nil, fmt.Errorf("invalid enum values token")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("invalid enum object start")
	}
	var vals []string
	for dec.More() {
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		var v string
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		vals = append(vals, v)
	}
	return vals, nil
}

func resolveEffectivePGType(rawType, typeSchema string) string {
	t := strings.TrimSpace(rawType)
	s := strings.TrimSpace(typeSchema)
	if s != "" && !strings.EqualFold(s, "pg_catalog") && !strings.EqualFold(s, "public") && !strings.Contains(t, ".") {
		return s + "." + t
	}
	return t
}

func normalizeDrizzleIndexKey(
	colOrExpr string,
	isExpr, asc, hasNullsFirst, nullsFirst bool,
	nullsStr, opClass string,
) domain.IndexKey {
	key := domain.IndexKey{Desc: !asc}
	if isExpr {
		norm := domain.NormalizeDefaultExpr(colOrExpr)
		if col, inlineOp, ok := splitInlineOpClassExpr(norm, opClass); ok {
			key.Column = domain.NormalizePGIdentifier(col)
			opClass = inlineOp
		} else {
			key.Expression = norm
		}
	} else {
		key.Column = domain.NormalizePGIdentifier(colOrExpr)
	}

	oc := strings.ToLower(strings.TrimSpace(opClass))
	if oc != "" && oc != "default" {
		key.OpClass = oc
	}

	if !key.Desc {
		// Mặc định PG cho ASC là NULLS LAST; chỉ gắn cờ khi yêu cầu ASC NULLS FIRST.
		if strings.EqualFold(strings.TrimSpace(nullsStr), "first") || (hasNullsFirst && nullsFirst) {
			key.HasNullsOrder = true
			key.NullsFirst = true
		}
	} else {
		// Mặc định PG cho DESC là NULLS FIRST; chỉ gắn cờ khi yêu cầu DESC NULLS LAST.
		if strings.EqualFold(strings.TrimSpace(nullsStr), "last") || (hasNullsFirst && !nullsFirst) {
			key.HasNullsOrder = true
			key.NullsFirst = false
		}
	}
	return key
}

func markPKColsNotNull(tbl *domain.TableModel, cols []string) {
	for _, c := range cols {
		if col, ok := tbl.Columns[c]; ok {
			col.NotNull = true
		}
	}
}

func normalizeIdentSlice(raw []string) []string {
	out := make([]string, len(raw))
	for i, s := range raw {
		out[i] = domain.NormalizePGIdentifier(s)
	}
	return out
}

func cleanShortToken(raw string) string {
	var b strings.Builder
	for i := range len(raw) {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			b.WriteByte(c)
			if b.Len() >= 24 {
				break
			}
		}
	}
	return b.String()
}

type drizzleV1FKEntity struct {
	Schema    string   `json:"schema"`
	Table     string   `json:"table"`
	Name      string   `json:"name"`
	Columns   []string `json:"columns"`
	SchemaTo  string   `json:"schemaTo"`
	TableTo   string   `json:"tableTo"`
	ColumnsTo []string `json:"columnsTo"`
	OnDelete  string   `json:"onDelete"`
	OnUpdate  string   `json:"onUpdate"`
}

type drizzleV1IndexEntity struct {
	Schema   string              `json:"schema"`
	Table    string              `json:"table"`
	Name     string              `json:"name"`
	IsUnique bool                `json:"isUnique"`
	Method   string              `json:"method"`
	Where    string              `json:"where"`
	Columns  []drizzleV1IndexCol `json:"columns"`
}

type drizzleV1IndexCol struct {
	Value        string `json:"value"`
	Expression   string `json:"expression"`
	IsExpression bool   `json:"isExpression"`
	Asc          *bool  `json:"asc"`
	NullsFirst   *bool  `json:"nullsFirst"`
	Nulls        string `json:"nulls"`
	OpClass      string `json:"opclass"`
}
