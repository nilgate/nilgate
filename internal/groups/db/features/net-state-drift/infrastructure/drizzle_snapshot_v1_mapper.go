package infrastructure

import (
	"encoding/json"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
)

type drizzleV1SnapshotFile struct {
	DDL []json.RawMessage `json:"ddl"`
}

type drizzleV1EntityEnvelope struct {
	EntityType string `json:"entityType"`
}

type drizzleV1EnumEntity struct {
	Schema string          `json:"schema"`
	Name   string          `json:"name"`
	Values json.RawMessage `json:"values"`
}

type drizzleV1TableEntity struct {
	Schema string `json:"schema"`
	Name   string `json:"name"`
}

type drizzleV1ColumnEntity struct {
	Schema     string          `json:"schema"`
	Table      string          `json:"table"`
	Name       string          `json:"name"`
	Type       string          `json:"type"`
	TypeSchema string          `json:"typeSchema"`
	Dimensions int             `json:"dimensions"`
	PrimaryKey bool            `json:"primaryKey"`
	NotNull    bool            `json:"notNull"`
	Default    json.RawMessage `json:"default"`
	Identity   json.RawMessage `json:"identity"`
}

type drizzleV1PKEntity struct {
	Schema  string   `json:"schema"`
	Table   string   `json:"table"`
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
}

type drizzleV1UniqueEntity struct {
	Schema           string   `json:"schema"`
	Table            string   `json:"table"`
	Name             string   `json:"name"`
	Columns          []string `json:"columns"`
	NullsNotDistinct bool     `json:"nullsNotDistinct"`
}

func mapDrizzleV1SnapshotBytes(raw []byte, file string) (*domain.SchemaModel, error) {
	var snap drizzleV1SnapshotFile
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
	}
	return MapDrizzleV1EntitiesToSchema(snap.DDL, file)
}

// MapDrizzleV1EntitiesToSchema chuyển danh sách thực thể DDL đã tái dựng của Drizzle v1 sang SchemaModel chuẩn.
func MapDrizzleV1EntitiesToSchema(entities []json.RawMessage, file string) (*domain.SchemaModel, error) {
	model := domain.NewSchemaModel()
	var colEntities, constraintEntities []json.RawMessage

	// Pha 1: nạp enums và tables trước.
	for _, raw := range entities {
		var env drizzleV1EntityEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
		}
		switch strings.TrimSpace(env.EntityType) {
		case "enums":
			if err := applyV1EnumEntity(model, raw, file); err != nil {
				return nil, err
			}
		case "tables":
			if err := applyV1TableEntity(model, raw, file); err != nil {
				return nil, err
			}
		case "columns":
			colEntities = append(colEntities, raw)
		case "pks", "uniques", "fks", "indexes":
			constraintEntities = append(constraintEntities, raw)
		}
	}
	// Pha 2: nạp columns theo đúng thứ tự xuất hiện.
	inlinePKs := make(map[string][]string)
	for _, raw := range colEntities {
		if err := applyV1ColumnEntity(model, raw, inlinePKs, file); err != nil {
			return nil, err
		}
	}
	// Pha 3: nạp pks, uniques, fks và indexes.
	for _, raw := range constraintEntities {
		if err := applyV1ConstraintOrIndexEntity(model, raw, file); err != nil {
			return nil, err
		}
	}
	for tblKey, cols := range inlinePKs {
		if tbl := model.Tables[tblKey]; tbl != nil && tbl.PrimaryKey == nil && len(cols) > 0 {
			tbl.PrimaryKey = &domain.PrimaryKeyModel{Name: tbl.Name + "_pkey", Columns: cols}
		}
	}
	return model, nil
}

func applyV1EnumEntity(model *domain.SchemaModel, raw json.RawMessage, file string) error {
	var e drizzleV1EnumEntity
	if err := json.Unmarshal(raw, &e); err != nil {
		return &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
	}
	vals, err := decodeEnumValuesOrdered(e.Values)
	if err != nil {
		return &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
	}
	schema, name := domain.CanonicalSchemaName(e.Schema), domain.NormalizePGIdentifier(e.Name)
	model.Enums[domain.CanonicalTableKey(schema, name)] = domain.EnumModel{Schema: schema, Name: name, Values: vals}
	return nil
}

func applyV1TableEntity(model *domain.SchemaModel, raw json.RawMessage, file string) error {
	var t drizzleV1TableEntity
	if err := json.Unmarshal(raw, &t); err != nil {
		return &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
	}
	ensureTableInModel(model, t.Schema, t.Name)
	return nil
}

func applyV1ColumnEntity(model *domain.SchemaModel, raw json.RawMessage, inlinePKs map[string][]string, file string) error {
	var c drizzleV1ColumnEntity
	if err := json.Unmarshal(raw, &c); err != nil {
		return &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
	}
	hasDef, rawDef, err := decodeSnapshotDefault(c.Default)
	if err != nil {
		return &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
	}
	tbl := ensureTableInModel(model, c.Schema, c.Table)
	effType := resolveEffectivePGType(c.Type, c.TypeSchema)
	if c.Dimensions > 0 && !strings.HasSuffix(effType, "]") {
		effType += strings.Repeat("[]", c.Dimensions)
	}
	col := domain.CanonicalizeColumnSpec(tbl.Schema, tbl.Name, c.Name, effType, c.NotNull, hasDef, rawDef)
	col.IsIdentity, col.IdentityAlways = decodeSnapshotIdentity(c.Identity)
	if c.PrimaryKey {
		col.NotNull = true
		tblKey := domain.CanonicalTableKey(tbl.Schema, tbl.Name)
		inlinePKs[tblKey] = append(inlinePKs[tblKey], col.Name)
	}
	if _, exists := tbl.Columns[col.Name]; !exists {
		tbl.ColumnOrder = append(tbl.ColumnOrder, col.Name)
	}
	tbl.Columns[col.Name] = &col
	return nil
}

func applyV1ConstraintOrIndexEntity(model *domain.SchemaModel, raw json.RawMessage, file string) error {
	var env drizzleV1EntityEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
	}
	switch strings.TrimSpace(env.EntityType) {
	case "pks":
		return applyV1PKEntity(model, raw, file)
	case "uniques":
		return applyV1UniqueEntity(model, raw, file)
	case "fks":
		return applyV1FKEntity(model, raw, file)
	case "indexes":
		return applyV1IndexEntity(model, raw, file)
	}
	return nil
}

func applyV1PKEntity(model *domain.SchemaModel, raw json.RawMessage, file string) error {
	var pk drizzleV1PKEntity
	if err := json.Unmarshal(raw, &pk); err != nil {
		return &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
	}
	tbl, cols := ensureTableInModel(model, pk.Schema, pk.Table), normalizeIdentSlice(pk.Columns)
	name := domain.NormalizePGIdentifier(pk.Name)
	if name == "" {
		name = tbl.Name + "_pkey"
	}
	tbl.PrimaryKey = &domain.PrimaryKeyModel{Name: name, Columns: cols}
	markPKColsNotNull(tbl, cols)
	return nil
}

func applyV1UniqueEntity(model *domain.SchemaModel, raw json.RawMessage, file string) error {
	var uq drizzleV1UniqueEntity
	if err := json.Unmarshal(raw, &uq); err != nil {
		return &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
	}
	tbl, name := ensureTableInModel(model, uq.Schema, uq.Table), domain.NormalizePGIdentifier(uq.Name)
	tbl.UniqueConstraints[name] = &domain.UniqueConstraintModel{
		Name: name, Columns: normalizeIdentSlice(uq.Columns), NullsNotDistinct: uq.NullsNotDistinct,
	}
	return nil
}

func applyV1FKEntity(model *domain.SchemaModel, raw json.RawMessage, file string) error {
	var fk drizzleV1FKEntity
	if err := json.Unmarshal(raw, &fk); err != nil {
		return &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
	}
	tbl, name := ensureTableInModel(model, fk.Schema, fk.Table), domain.NormalizePGIdentifier(fk.Name)
	tbl.ForeignKeys[name] = &domain.ForeignKeyModel{
		Name: name, Columns: normalizeIdentSlice(fk.Columns),
		RefSchema: domain.CanonicalSchemaName(fk.SchemaTo), RefTable: domain.NormalizePGIdentifier(fk.TableTo),
		RefColumns: normalizeIdentSlice(fk.ColumnsTo),
		OnDelete:   domain.NormalizeFKAction(fk.OnDelete), OnUpdate: domain.NormalizeFKAction(fk.OnUpdate),
	}
	return nil
}

func applyV1IndexEntity(model *domain.SchemaModel, raw json.RawMessage, file string) error {
	var idx drizzleV1IndexEntity
	if err := json.Unmarshal(raw, &idx); err != nil {
		return &SnapshotMapperError{Kind: ErrSnapshotInvalidJSON, File: file}
	}
	tbl := ensureTableInModel(model, idx.Schema, idx.Table)
	keys := make([]domain.IndexKey, 0, len(idx.Columns))
	for _, c := range idx.Columns {
		val := c.Value
		if strings.TrimSpace(val) == "" {
			val = c.Expression
		}
		asc := c.Asc == nil || *c.Asc
		hasNF := c.NullsFirst != nil
		nf := hasNF && *c.NullsFirst
		keys = append(keys, normalizeDrizzleIndexKey(val, c.IsExpression, asc, hasNF, nf, c.Nulls, c.OpClass))
	}
	method := strings.ToLower(strings.TrimSpace(idx.Method))
	if method == "" {
		method = "btree"
	}
	name := domain.NormalizePGIdentifier(idx.Name)
	tbl.Indexes[name] = &domain.IndexModel{
		Name: name, Unique: idx.IsUnique, Method: method, Keys: keys,
		WherePredicate: domain.NormalizeDefaultExpr(idx.Where),
	}
	return nil
}
