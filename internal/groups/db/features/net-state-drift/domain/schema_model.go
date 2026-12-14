// Package domain chứa mô hình miền lược đồ thuần khiết trên miền chiếu hữu hạn M cho net-state-drift (0 IO, 0 env, 0 exec).
package domain

import (
	"slices"
	"strings"
)

// DefaultSchema là tên schema mặc định của PostgreSQL khi không chỉ định tường minh.
const DefaultSchema = "public"

// SchemaModel biểu diễn trạng thái lược đồ cơ sở dữ liệu trên miền chiếu hữu hạn M (SPEC-008).
type SchemaModel struct {
	Tables map[string]*TableModel
	Enums  map[string]EnumModel
}

// TableModel mô tả cấu trúc một bảng trong miền chiếu M.
type TableModel struct {
	Schema            string
	Name              string
	IsPartitioned     bool
	Columns           map[string]*ColumnModel
	ColumnOrder       []string
	PrimaryKey        *PrimaryKeyModel
	UniqueConstraints map[string]*UniqueConstraintModel
	ForeignKeys       map[string]*ForeignKeyModel
	Indexes           map[string]*IndexModel
}

// ColumnModel mô tả đặc tả chuẩn hóa của một cột.
type ColumnModel struct {
	Name             string
	CanonicalType    string
	NotNull          bool
	HasDefault       bool
	CanonicalDefault string
	IsIdentity       bool
	IdentityAlways   bool
}

// PrimaryKeyModel mô tả ràng buộc khóa chính của bảng.
type PrimaryKeyModel struct {
	Name    string
	Columns []string
}

// UniqueConstraintModel mô tả ràng buộc UNIQUE trên tập cột.
type UniqueConstraintModel struct {
	Name             string
	Columns          []string
	NullsNotDistinct bool
}

// ForeignKeyModel mô tả ràng buộc khóa ngoại giữa hai bảng.
type ForeignKeyModel struct {
	Name       string
	Columns    []string
	RefSchema  string
	RefTable   string
	RefColumns []string
	OnDelete   string
	OnUpdate   string
}

// IndexKey mô tả một thành phần khóa (cột hoặc biểu thức) của chỉ mục.
type IndexKey struct {
	Column        string
	Expression    string
	Desc          bool
	NullsFirst    bool
	HasNullsOrder bool
	OpClass       string
}

// IndexModel mô tả một chỉ mục trong miền chiếu M.
type IndexModel struct {
	Name           string
	Unique         bool
	Method         string
	Keys           []IndexKey
	WherePredicate string
}

// EnumModel mô tả một kiểu ENUM tùy biến trong lược đồ.
type EnumModel struct {
	Schema string
	Name   string
	Values []string
}

// NewSchemaModel khởi tạo SchemaModel rỗng sẵn sàng sử dụng.
func NewSchemaModel() *SchemaModel {
	return &SchemaModel{
		Tables: make(map[string]*TableModel),
		Enums:  make(map[string]EnumModel),
	}
}

// NewTableModel khởi tạo TableModel rỗng theo schema và tên bảng chuẩn hóa.
func NewTableModel(schema, name string) *TableModel {
	return &TableModel{
		Schema:            CanonicalSchemaName(schema),
		Name:              NormalizePGIdentifier(name),
		Columns:           make(map[string]*ColumnModel),
		UniqueConstraints: make(map[string]*UniqueConstraintModel),
		ForeignKeys:       make(map[string]*ForeignKeyModel),
		Indexes:           make(map[string]*IndexModel),
	}
}

// Clone tạo bản sao sâu độc lập của SchemaModel phục vụ phép áp dụng Apply(stmt, S).
func (m *SchemaModel) Clone() *SchemaModel {
	if m == nil {
		return nil
	}
	out := &SchemaModel{
		Tables: make(map[string]*TableModel, len(m.Tables)),
		Enums:  make(map[string]EnumModel, len(m.Enums)),
	}
	for k, tbl := range m.Tables {
		out.Tables[k] = tbl.Clone()
	}
	for k, enum := range m.Enums {
		out.Enums[k] = EnumModel{
			Schema: enum.Schema,
			Name:   enum.Name,
			Values: slices.Clone(enum.Values),
		}
	}
	return out
}

// SortedTableKeys trả danh sách khóa bảng đã sắp xếp tất định theo thứ tự từ điển.
func (m *SchemaModel) SortedTableKeys() []string {
	if m == nil || len(m.Tables) == 0 {
		return []string{}
	}
	keys := make([]string, 0, len(m.Tables))
	for k := range m.Tables {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// Clone tạo bản sao sâu độc lập của TableModel.
func (t *TableModel) Clone() *TableModel {
	if t == nil {
		return nil
	}
	out := &TableModel{
		Schema:            t.Schema,
		Name:              t.Name,
		IsPartitioned:     t.IsPartitioned,
		Columns:           make(map[string]*ColumnModel, len(t.Columns)),
		ColumnOrder:       slices.Clone(t.ColumnOrder),
		UniqueConstraints: make(map[string]*UniqueConstraintModel, len(t.UniqueConstraints)),
		ForeignKeys:       make(map[string]*ForeignKeyModel, len(t.ForeignKeys)),
		Indexes:           make(map[string]*IndexModel, len(t.Indexes)),
	}
	for k, c := range t.Columns {
		if c != nil {
			cp := *c
			out.Columns[k] = &cp
		}
	}
	if t.PrimaryKey != nil {
		out.PrimaryKey = &PrimaryKeyModel{Name: t.PrimaryKey.Name, Columns: slices.Clone(t.PrimaryKey.Columns)}
	}
	for k, u := range t.UniqueConstraints {
		if u != nil {
			out.UniqueConstraints[k] = &UniqueConstraintModel{
				Name: u.Name, Columns: slices.Clone(u.Columns), NullsNotDistinct: u.NullsNotDistinct,
			}
		}
	}
	for k, fk := range t.ForeignKeys {
		if fk != nil {
			out.ForeignKeys[k] = &ForeignKeyModel{
				Name: fk.Name, Columns: slices.Clone(fk.Columns),
				RefSchema: fk.RefSchema, RefTable: fk.RefTable, RefColumns: slices.Clone(fk.RefColumns),
				OnDelete: fk.OnDelete, OnUpdate: fk.OnUpdate,
			}
		}
	}
	for k, idx := range t.Indexes {
		if idx != nil {
			out.Indexes[k] = &IndexModel{
				Name: idx.Name, Unique: idx.Unique, Method: idx.Method,
				Keys: slices.Clone(idx.Keys), WherePredicate: idx.WherePredicate,
			}
		}
	}
	return out
}

// NormalizePGIdentifier chuẩn hóa định danh PostgreSQL (giữ case trong ngoặc kép, hạ chữ thường ngoài ngoặc).
func NormalizePGIdentifier(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return strings.ReplaceAll(s[1:len(s)-1], `""`, `"`)
	}
	return strings.ToLower(s)
}

// CanonicalSchemaName chuẩn hóa tên schema về mặc định "public" khi rỗng.
func CanonicalSchemaName(schema string) string {
	if s := NormalizePGIdentifier(schema); s != "" {
		return s
	}
	return DefaultSchema
}

// CanonicalTableKey dựng khóa bảng chuẩn hóa dạng "<schema>.<table>".
func CanonicalTableKey(schema, table string) string {
	return CanonicalSchemaName(schema) + "." + NormalizePGIdentifier(table)
}

// NormalizeFKAction chuẩn hóa hành động khóa ngoại PostgreSQL về chữ hoa gọn, mặc định "NO ACTION".
func NormalizeFKAction(raw string) string {
	parts := strings.Fields(raw)
	if len(parts) == 0 {
		return "NO ACTION"
	}
	return strings.ToUpper(strings.Join(parts, " "))
}
