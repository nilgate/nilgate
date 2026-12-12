package domain

import (
	"fmt"
	"strings"
)

// IndexTarget xác định một chỉ mục đích theo cặp schema và tên chỉ mục.
type IndexTarget struct {
	Schema string
	Name   string
}

// CreateIndexStmt mô tả lệnh CREATE [UNIQUE] INDEX [CONCURRENTLY] [IF NOT EXISTS].
type CreateIndexStmt struct {
	Line           int
	Name           string
	Schema         string
	Table          string
	Unique         bool
	Concurrently   bool
	IfNotExists    bool
	Only           bool
	Method         string
	Keys           []IndexKey
	WherePredicate string
}

func (s CreateIndexStmt) Kind() DDLStmtKind { return StmtCreateIndex }
func (s CreateIndexStmt) SourceLine() int   { return s.Line }

// DropIndexStmt mô tả lệnh DROP INDEX [CONCURRENTLY] [IF EXISTS] ... [CASCADE].
type DropIndexStmt struct {
	Line         int
	Targets      []IndexTarget
	Concurrently bool
	IfExists     bool
	Cascade      bool
}

func (s DropIndexStmt) Kind() DDLStmtKind { return StmtDropIndex }
func (s DropIndexStmt) SourceLine() int   { return s.Line }

// RenameIndexStmt mô tả lệnh ALTER INDEX [IF EXISTS] ... RENAME TO ...
type RenameIndexStmt struct {
	Line     int
	Schema   string
	OldName  string
	NewName  string
	IfExists bool
}

func (s RenameIndexStmt) Kind() DDLStmtKind { return StmtRenameIndex }
func (s RenameIndexStmt) SourceLine() int   { return s.Line }

func applyCreateIndex(st CreateIndexStmt, state *SchemaModel) error {
	tableKey := CanonicalTableKey(st.Schema, st.Table)
	tbl, exists := state.Tables[tableKey]
	if !exists {
		return &ApplyError{Kind: ErrTableNotFound, Line: st.Line, Object: tableKey}
	}
	normKeys, err := normalizeIndexKeys(tbl, st.Keys, st.Line)
	if err != nil {
		return err
	}
	idxName := NormalizePGIdentifier(st.Name)
	if idxName == "" {
		idxName = defaultIndexName(tbl.Name, normKeys)
	}
	if findIndexOwnerInSchema(state, tbl.Schema, idxName) != nil {
		if st.IfNotExists {
			return nil
		}
		return &ApplyError{Kind: ErrIndexAlreadyExists, Line: st.Line, Object: tbl.Schema + "." + idxName}
	}
	method := strings.ToLower(strings.TrimSpace(st.Method))
	if method == "" {
		method = "btree"
	}
	tbl.Indexes[idxName] = &IndexModel{
		Name:           idxName,
		Unique:         st.Unique,
		Method:         method,
		Keys:           normKeys,
		WherePredicate: NormalizeDefaultExpr(st.WherePredicate),
	}
	return nil
}

func applyDropIndex(st DropIndexStmt, state *SchemaModel) error {
	for _, target := range st.Targets {
		schema := CanonicalSchemaName(target.Schema)
		name := NormalizePGIdentifier(target.Name)
		owner := findIndexOwnerInSchema(state, schema, name)
		if owner == nil {
			if st.IfExists {
				continue
			}
			return &ApplyError{Kind: ErrIndexNotFound, Line: st.Line, Object: schema + "." + name}
		}
		delete(owner.Indexes, name)
	}
	return nil
}

func applyRenameIndex(st RenameIndexStmt, state *SchemaModel) error {
	schema := CanonicalSchemaName(st.Schema)
	oldName, newName := NormalizePGIdentifier(st.OldName), NormalizePGIdentifier(st.NewName)
	owner := findIndexOwnerInSchema(state, schema, oldName)
	if owner == nil {
		if st.IfExists {
			return nil
		}
		return &ApplyError{Kind: ErrIndexNotFound, Line: st.Line, Object: schema + "." + oldName}
	}
	if oldName == newName {
		return nil
	}
	if findIndexOwnerInSchema(state, schema, newName) != nil {
		return &ApplyError{Kind: ErrIndexAlreadyExists, Line: st.Line, Object: schema + "." + newName}
	}
	idx := owner.Indexes[oldName]
	delete(owner.Indexes, oldName)
	idx.Name = newName
	owner.Indexes[newName] = idx
	return nil
}

func normalizeIndexKeys(tbl *TableModel, rawKeys []IndexKey, line int) ([]IndexKey, error) {
	if len(rawKeys) == 0 {
		return nil, &ApplyError{Kind: ErrInvalidConstraint, Line: line, Object: tbl.Name}
	}
	out := make([]IndexKey, len(rawKeys))
	for i, k := range rawKeys {
		col := NormalizePGIdentifier(k.Column)
		expr := strings.TrimSpace(k.Expression)
		switch {
		case col != "":
			if _, ok := tbl.Columns[col]; !ok {
				return nil, &ApplyError{Kind: ErrColumnNotFound, Line: line, Object: tbl.Name + "." + col}
			}
			k.Column, k.Expression = col, ""
		case expr != "":
			k.Column, k.Expression = "", NormalizeDefaultExpr(expr)
		default:
			return nil, &ApplyError{Kind: ErrInvalidConstraint, Line: line, Object: tbl.Name}
		}
		k.OpClass = strings.ToLower(strings.TrimSpace(k.OpClass))
		out[i] = k
	}
	return out, nil
}

func defaultIndexName(tblName string, keys []IndexKey) string {
	parts := make([]string, 0, len(keys)+2)
	parts = append(parts, tblName)
	for i, k := range keys {
		if k.Column != "" {
			parts = append(parts, k.Column)
		} else {
			parts = append(parts, fmt.Sprintf("expr%d", i+1))
		}
	}
	parts = append(parts, "idx")
	return strings.Join(parts, "_")
}

func findIndexOwnerInSchema(state *SchemaModel, schema, idxName string) *TableModel {
	for _, tbl := range state.Tables {
		if tbl.Schema != schema {
			continue
		}
		if _, exists := tbl.Indexes[idxName]; exists {
			return tbl
		}
	}
	return nil
}
