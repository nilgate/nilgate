// Package infrastructure hiện thực adapter nạp snapshot Drizzle và chuyển AST PostgreSQL sang miền net-state-drift.
package infrastructure

import (
	"encoding/json"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
)

type drizzleSnapshotHeader struct {
	Version string `json:"version"`
	Dialect string `json:"dialect"`
}

type drizzleV0SnapshotJSON struct {
	Version string                    `json:"version"`
	Dialect string                    `json:"dialect"`
	Enums   map[string]drizzleV0Enum  `json:"enums"`
	Tables  map[string]drizzleV0Table `json:"tables"`
}

type drizzleV0Enum struct {
	Name   string          `json:"name"`
	Schema string          `json:"schema"`
	Values json.RawMessage `json:"values"`
}

type drizzleV0Table struct {
	Name                 string                         `json:"name"`
	Schema               string                         `json:"schema"`
	Columns              map[string]drizzleV0Column     `json:"columns"`
	Indexes              map[string]drizzleV0Index      `json:"indexes"`
	ForeignKeys          map[string]drizzleV0ForeignKey `json:"foreignKeys"`
	CompositePrimaryKeys map[string]drizzleV0PrimaryKey `json:"compositePrimaryKeys"`
	UniqueConstraints    map[string]drizzleV0Unique     `json:"uniqueConstraints"`
}

type drizzleV0Column struct {
	Name       string          `json:"name"`
	Type       string          `json:"type"`
	TypeSchema string          `json:"typeSchema"`
	PrimaryKey bool            `json:"primaryKey"`
	NotNull    bool            `json:"notNull"`
	Default    json.RawMessage `json:"default"`
	Identity   json.RawMessage `json:"identity"`
}

type drizzleV0Index struct {
	Name     string            `json:"name"`
	Columns  []json.RawMessage `json:"columns"`
	IsUnique bool              `json:"isUnique"`
	Method   string            `json:"method"`
	Where    string            `json:"where"`
}

type drizzleV0IndexColObj struct {
	Expression   string `json:"expression"`
	IsExpression bool   `json:"isExpression"`
	Asc          *bool  `json:"asc"`
	Nulls        string `json:"nulls"`
	OpClass      string `json:"opclass"`
}

type drizzleV0ForeignKey struct {
	Name        string   `json:"name"`
	TableFrom   string   `json:"tableFrom"`
	TableTo     string   `json:"tableTo"`
	SchemaTo    string   `json:"schemaTo"`
	ColumnsFrom []string `json:"columnsFrom"`
	ColumnsTo   []string `json:"columnsTo"`
	OnDelete    string   `json:"onDelete"`
	OnUpdate    string   `json:"onUpdate"`
}

type drizzleV0PrimaryKey struct {
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
}

type drizzleV0Unique struct {
	Name             string   `json:"name"`
	Columns          []string `json:"columns"`
	NullsNotDistinct bool     `json:"nullsNotDistinct"`
}

// MapDrizzleSnapshotToSchema tự nhận diện phiên bản Drizzle snapshot (v0: 5/6/7, v1: 8) và chuyển sang SchemaModel.
func MapDrizzleSnapshotToSchema(raw []byte, file string) (*domain.SchemaModel, error) {
	var hdr drizzleSnapshotHeader
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return nil, &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
	}
	version := strings.TrimSpace(hdr.Version)
	dialect := strings.TrimSpace(hdr.Dialect)
	switch version {
	case "5", "6", "7":
		if dialect != "" && dialect != "postgresql" {
			return nil, &SnapshotMapperError{Kind: ErrUnsupportedSnapshotDialect, File: file, Token: cleanShortToken(dialect)}
		}
		return MapDrizzleV0SnapshotToSchema(raw, file)
	case "8":
		if dialect != "postgresql" {
			return nil, &SnapshotMapperError{Kind: ErrUnsupportedSnapshotDialect, File: file, Token: cleanShortToken(dialect)}
		}
		return mapDrizzleV1SnapshotBytes(raw, file)
	default:
		return nil, &SnapshotMapperError{Kind: ErrUnsupportedSnapshotVersion, File: file, Token: cleanShortToken(version)}
	}
}

// MapDrizzleV0SnapshotToSchema chuyển đổi snapshot Drizzle v0 (version 5/6/7) sang SchemaModel chuẩn.
func MapDrizzleV0SnapshotToSchema(raw []byte, file string) (*domain.SchemaModel, error) {
	var snap drizzleV0SnapshotJSON
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
	}
	model := domain.NewSchemaModel()
	for _, enumKey := range sortedMapKeys(snap.Enums) {
		e := snap.Enums[enumKey]
		vals, err := decodeEnumValuesOrdered(e.Values)
		if err != nil {
			return nil, &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
		}
		schema := domain.CanonicalSchemaName(e.Schema)
		name := domain.NormalizePGIdentifier(e.Name)
		model.Enums[domain.CanonicalTableKey(schema, name)] = domain.EnumModel{
			Schema: schema, Name: name, Values: vals,
		}
	}
	for _, tblKey := range sortedMapKeys(snap.Tables) {
		tbl, err := mapV0Table(snap.Tables[tblKey], file)
		if err != nil {
			return nil, err
		}
		model.Tables[domain.CanonicalTableKey(tbl.Schema, tbl.Name)] = tbl
	}
	return model, nil
}

func mapV0Table(rawTbl drizzleV0Table, file string) (*domain.TableModel, error) {
	tbl := domain.NewTableModel(rawTbl.Schema, rawTbl.Name)
	var inlinePKCols []string
	for _, colKey := range sortedMapKeys(rawTbl.Columns) {
		c := rawTbl.Columns[colKey]
		hasDef, rawDef, err := decodeSnapshotDefault(c.Default)
		if err != nil {
			return nil, &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
		}
		effType := resolveEffectivePGType(c.Type, c.TypeSchema)
		col := domain.CanonicalizeColumnSpec(tbl.Schema, tbl.Name, c.Name, effType, c.NotNull, hasDef, rawDef)
		col.IsIdentity, col.IdentityAlways = decodeSnapshotIdentity(c.Identity)
		if c.PrimaryKey {
			col.NotNull = true
			inlinePKCols = append(inlinePKCols, col.Name)
		}
		tbl.Columns[col.Name] = &col
		tbl.ColumnOrder = append(tbl.ColumnOrder, col.Name)
	}
	if err := mapV0ConstraintsAndIndexes(tbl, rawTbl, inlinePKCols, file); err != nil {
		return nil, err
	}
	return tbl, nil
}

func mapV0ConstraintsAndIndexes(tbl *domain.TableModel, rawTbl drizzleV0Table, inlinePKCols []string, file string) error {
	for _, pkKey := range sortedMapKeys(rawTbl.CompositePrimaryKeys) {
		pk := rawTbl.CompositePrimaryKeys[pkKey]
		cols := normalizeIdentSlice(pk.Columns)
		pkName := domain.NormalizePGIdentifier(pk.Name)
		if pkName == "" {
			pkName = tbl.Name + "_pkey"
		}
		tbl.PrimaryKey = &domain.PrimaryKeyModel{Name: pkName, Columns: cols}
		markPKColsNotNull(tbl, cols)
	}
	if tbl.PrimaryKey == nil && len(inlinePKCols) > 0 {
		tbl.PrimaryKey = &domain.PrimaryKeyModel{Name: tbl.Name + "_pkey", Columns: inlinePKCols}
	}
	for _, uqKey := range sortedMapKeys(rawTbl.UniqueConstraints) {
		uq := rawTbl.UniqueConstraints[uqKey]
		name := domain.NormalizePGIdentifier(uq.Name)
		tbl.UniqueConstraints[name] = &domain.UniqueConstraintModel{
			Name: name, Columns: normalizeIdentSlice(uq.Columns), NullsNotDistinct: uq.NullsNotDistinct,
		}
	}
	for _, fkKey := range sortedMapKeys(rawTbl.ForeignKeys) {
		fk := rawTbl.ForeignKeys[fkKey]
		name := domain.NormalizePGIdentifier(fk.Name)
		tbl.ForeignKeys[name] = &domain.ForeignKeyModel{
			Name: name, Columns: normalizeIdentSlice(fk.ColumnsFrom),
			RefSchema: domain.CanonicalSchemaName(fk.SchemaTo), RefTable: domain.NormalizePGIdentifier(fk.TableTo),
			RefColumns: normalizeIdentSlice(fk.ColumnsTo),
			OnDelete:   domain.NormalizeFKAction(fk.OnDelete), OnUpdate: domain.NormalizeFKAction(fk.OnUpdate),
		}
	}
	for _, idxKey := range sortedMapKeys(rawTbl.Indexes) {
		idx, err := mapV0Index(rawTbl.Indexes[idxKey], file)
		if err != nil {
			return err
		}
		tbl.Indexes[idx.Name] = idx
	}
	return nil
}

func mapV0Index(rawIdx drizzleV0Index, file string) (*domain.IndexModel, error) {
	keys := make([]domain.IndexKey, 0, len(rawIdx.Columns))
	for _, rawCol := range rawIdx.Columns {
		trimmed := strings.TrimSpace(string(rawCol))
		if trimmed == "" {
			continue
		}
		if trimmed[0] == '"' {
			var colName string
			if err := json.Unmarshal(rawCol, &colName); err != nil {
				return nil, &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
			}
			keys = append(keys, domain.IndexKey{Column: domain.NormalizePGIdentifier(colName)})
			continue
		}
		var obj drizzleV0IndexColObj
		if err := json.Unmarshal(rawCol, &obj); err != nil {
			return nil, &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
		}
		asc := obj.Asc == nil || *obj.Asc
		keys = append(keys, normalizeDrizzleIndexKey(obj.Expression, obj.IsExpression, asc, false, false, obj.Nulls, obj.OpClass))
	}
	method := strings.ToLower(strings.TrimSpace(rawIdx.Method))
	if method == "" {
		method = "btree"
	}
	return &domain.IndexModel{
		Name: domain.NormalizePGIdentifier(rawIdx.Name), Unique: rawIdx.IsUnique,
		Method: method, Keys: keys, WherePredicate: domain.NormalizeDefaultExpr(rawIdx.Where),
	}, nil
}
