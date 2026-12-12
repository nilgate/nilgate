package domain

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// DriftKind phân loại nguyên nhân lệch trạng thái giữa S_final (.sql) và S_N (snapshot) trên miền chiếu M.
type DriftKind string

const (
	DriftEnumMissing        DriftKind = "enum_missing"
	DriftEnumExtra          DriftKind = "enum_extra"
	DriftEnumMismatch       DriftKind = "enum_mismatch"
	DriftTableMissing       DriftKind = "table_missing"
	DriftTableExtra         DriftKind = "table_extra"
	DriftColumnMissing      DriftKind = "column_missing"
	DriftColumnExtra        DriftKind = "column_extra"
	DriftColumnMismatch     DriftKind = "column_mismatch"
	DriftPrimaryKeyMissing  DriftKind = "primary_key_missing"
	DriftPrimaryKeyExtra    DriftKind = "primary_key_extra"
	DriftPrimaryKeyMismatch DriftKind = "primary_key_mismatch"
	DriftUniqueMissing      DriftKind = "unique_missing"
	DriftUniqueExtra        DriftKind = "unique_extra"
	DriftForeignKeyMissing  DriftKind = "foreign_key_missing"
	DriftForeignKeyExtra    DriftKind = "foreign_key_extra"
	DriftForeignKeyMismatch DriftKind = "foreign_key_mismatch"
	DriftIndexMissing       DriftKind = "index_missing"
	DriftIndexExtra         DriftKind = "index_extra"
	DriftIndexMismatch      DriftKind = "index_mismatch"
)

// DriftItem mô tả chi tiết một điểm lệch cấu trúc trên miền M (0% literal SQL theo BR-012).
type DriftItem struct {
	Kind         DriftKind
	Schema       string
	Table        string
	ObjectName   string
	Attribute    string
	ExpectedMeta string
	ActualMeta   string
	SuggestedDDL string
}

// ProjectionDiffResult là kết quả đối soát Project_M(S_final) == Project_M(S_N).
type ProjectionDiffResult struct {
	Match bool
	Items []DriftItem
}

// ProjectAndDiff so khớp toàn diện lược đồ đích S_N với lược đồ thực thi từ .sql S_final trên miền chiếu M.
func ProjectAndDiff(finalState, targetState *SchemaModel) ProjectionDiffResult {
	if finalState == nil {
		finalState = NewSchemaModel()
	}
	if targetState == nil {
		targetState = NewSchemaModel()
	}

	var items []DriftItem
	items = append(items, diffEnums(finalState.Enums, targetState.Enums)...)
	items = append(items, diffTables(finalState.Tables, targetState.Tables)...)
	SortDriftItems(items)

	if len(items) == 0 {
		return ProjectionDiffResult{Match: true, Items: []DriftItem{}}
	}
	return ProjectionDiffResult{Match: false, Items: items}
}

func diffEnums(finalEnums, targetEnums map[string]EnumModel) []DriftItem {
	var items []DriftItem
	for key, tEnum := range targetEnums {
		fEnum, exists := finalEnums[key]
		if !exists {
			items = append(items, DriftItem{
				Kind: DriftEnumMissing, Schema: tEnum.Schema, ObjectName: tEnum.Name,
				ExpectedMeta: fmt.Sprintf("count=%d", len(tEnum.Values)), ActualMeta: "absent",
			})
			continue
		}
		if !slices.Equal(fEnum.Values, tEnum.Values) {
			items = append(items, DriftItem{
				Kind: DriftEnumMismatch, Schema: tEnum.Schema, ObjectName: tEnum.Name, Attribute: "enum_values",
				ExpectedMeta: fmt.Sprintf("count=%d", len(tEnum.Values)),
				ActualMeta:   fmt.Sprintf("count=%d", len(fEnum.Values)),
			})
		}
	}
	for key, fEnum := range finalEnums {
		if _, exists := targetEnums[key]; !exists {
			items = append(items, DriftItem{
				Kind: DriftEnumExtra, Schema: fEnum.Schema, ObjectName: fEnum.Name,
				ExpectedMeta: "absent", ActualMeta: fmt.Sprintf("count=%d", len(fEnum.Values)),
				SuggestedDDL: fmt.Sprintf("DROP TYPE IF EXISTS %s.%s;", quotePGIdent(fEnum.Schema), quotePGIdent(fEnum.Name)),
			})
		}
	}
	return items
}

func diffTables(finalTables, targetTables map[string]*TableModel) []DriftItem {
	var items []DriftItem
	for key, tTbl := range targetTables {
		fTbl, exists := finalTables[key]
		if !exists {
			items = append(items, DriftItem{
				Kind: DriftTableMissing, Schema: tTbl.Schema, Table: tTbl.Name, ObjectName: tTbl.Name,
				ExpectedMeta: "present", ActualMeta: "absent",
			})
			continue
		}
		items = append(items, diffColumns(fTbl, tTbl)...)
		items = append(items, diffPrimaryKey(fTbl, tTbl)...)
		items = append(items, diffUniqueConstraints(fTbl, tTbl)...)
		items = append(items, diffForeignKeys(fTbl, tTbl)...)
		items = append(items, diffIndexes(fTbl, tTbl)...)
	}
	for key, fTbl := range finalTables {
		if _, exists := targetTables[key]; !exists {
			items = append(items, DriftItem{
				Kind: DriftTableExtra, Schema: fTbl.Schema, Table: fTbl.Name, ObjectName: fTbl.Name,
				ExpectedMeta: "absent", ActualMeta: "present",
				SuggestedDDL: fmt.Sprintf("DROP TABLE %s;", qualifiedTableSQL(fTbl.Schema, fTbl.Name)),
			})
		}
	}
	return items
}

func diffColumns(finalTbl, targetTbl *TableModel) []DriftItem {
	var items []DriftItem
	qTable := qualifiedTableSQL(targetTbl.Schema, targetTbl.Name)
	for colName, tCol := range targetTbl.Columns {
		fCol, exists := finalTbl.Columns[colName]
		if !exists {
			items = append(items, DriftItem{
				Kind: DriftColumnMissing, Schema: targetTbl.Schema, Table: targetTbl.Name, ObjectName: colName,
				ExpectedMeta: tCol.CanonicalType, ActualMeta: "absent",
				SuggestedDDL: suggestAddColumnDDL(qTable, tCol),
			})
			continue
		}
		items = append(items, diffSingleColumn(targetTbl.Schema, targetTbl.Name, qTable, fCol, tCol)...)
	}
	for colName, fCol := range finalTbl.Columns {
		if _, exists := targetTbl.Columns[colName]; !exists {
			items = append(items, DriftItem{
				Kind: DriftColumnExtra, Schema: finalTbl.Schema, Table: finalTbl.Name, ObjectName: colName,
				ExpectedMeta: "absent", ActualMeta: fCol.CanonicalType,
				SuggestedDDL: fmt.Sprintf("ALTER TABLE %s DROP COLUMN %s;", qTable, quotePGIdent(colName)),
			})
		}
	}
	return items
}

func diffSingleColumn(schema, table, qTable string, fCol, tCol *ColumnModel) []DriftItem {
	var items []DriftItem
	qCol := quotePGIdent(tCol.Name)
	if fCol.CanonicalType != tCol.CanonicalType {
		items = append(items, DriftItem{
			Kind: DriftColumnMismatch, Schema: schema, Table: table, ObjectName: tCol.Name, Attribute: "type",
			ExpectedMeta: tCol.CanonicalType, ActualMeta: fCol.CanonicalType,
			SuggestedDDL: fmt.Sprintf("ALTER TABLE %s ALTER COLUMN %s TYPE %s;", qTable, qCol, tCol.CanonicalType),
		})
	}
	if fCol.NotNull != tCol.NotNull {
		action := "DROP NOT NULL"
		if tCol.NotNull {
			action = "SET NOT NULL"
		}
		items = append(items, DriftItem{
			Kind: DriftColumnMismatch, Schema: schema, Table: table, ObjectName: tCol.Name, Attribute: "not_null",
			ExpectedMeta: strconv.FormatBool(tCol.NotNull), ActualMeta: strconv.FormatBool(fCol.NotNull),
			SuggestedDDL: fmt.Sprintf("ALTER TABLE %s ALTER COLUMN %s %s;", qTable, qCol, action),
		})
	}
	if fCol.HasDefault != tCol.HasDefault || (tCol.HasDefault && fCol.CanonicalDefault != tCol.CanonicalDefault) {
		items = append(items, buildDefaultDriftItem(schema, table, qTable, qCol, tCol.Name, fCol.HasDefault, tCol.HasDefault))
	}
	return items
}

func buildDefaultDriftItem(schema, table, qTable, qCol, colName string, fHas, tHas bool) DriftItem {
	item := DriftItem{Kind: DriftColumnMismatch, Schema: schema, Table: table, ObjectName: colName, Attribute: "default"}
	switch {
	case !fHas && tHas:
		item.ExpectedMeta, item.ActualMeta = "present", "absent"
	case fHas && !tHas:
		item.ExpectedMeta, item.ActualMeta = "absent", "present"
		item.SuggestedDDL = fmt.Sprintf("ALTER TABLE %s ALTER COLUMN %s DROP DEFAULT;", qTable, qCol)
	default:
		item.ExpectedMeta, item.ActualMeta = "snapshot_default", "modified_default"
	}
	return item
}

// SortDriftItems sắp xếp danh sách DriftItem tất định theo mọi khóa cấu trúc phục vụ NFR-8.
func SortDriftItems(items []DriftItem) {
	slices.SortFunc(items, func(a, b DriftItem) int {
		if c := cmp.Compare(a.Schema, b.Schema); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Table, b.Table); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ObjectName, b.ObjectName); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Attribute, b.Attribute); c != 0 {
			return c
		}
		return cmp.Compare(a.ExpectedMeta, b.ExpectedMeta)
	})
}

func quotePGIdent(ident string) string {
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

func qualifiedTableSQL(schema, table string) string {
	return quotePGIdent(CanonicalSchemaName(schema)) + "." + quotePGIdent(table)
}

func suggestAddColumnDDL(qTable string, col *ColumnModel) string {
	notNullClause := ""
	if col.NotNull {
		notNullClause = " NOT NULL"
	}
	return fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s%s;", qTable, quotePGIdent(col.Name), col.CanonicalType, notNullClause)
}

func sortedIndexMapKeys(m map[string]*IndexModel) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
