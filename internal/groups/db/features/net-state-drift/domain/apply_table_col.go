package domain

import "slices"

// Apply áp dụng thuần khiết một lệnh DDL lên bản sao sâu của state và trả về trạng thái mới.
func Apply(stmt DDLStatement, state *SchemaModel) (*SchemaModel, error) {
	if stmt == nil {
		return nil, &ApplyError{Kind: ErrNilStatement}
	}
	next := state.Clone()
	if next == nil {
		next = NewSchemaModel()
	}
	if err := applyInPlace(stmt, next); err != nil {
		return nil, err
	}
	return next, nil
}

// ApplyStatements áp dụng tuần tự danh sách lệnh DDL lên bản sao sâu của trạng thái ban đầu.
func ApplyStatements(initial *SchemaModel, stmts []DDLStatement) (*SchemaModel, error) {
	cur := initial.Clone()
	if cur == nil {
		cur = NewSchemaModel()
	}
	for _, stmt := range stmts {
		if stmt == nil {
			return nil, &ApplyError{Kind: ErrNilStatement}
		}
		if err := applyInPlace(stmt, cur); err != nil {
			return nil, err
		}
	}
	return cur, nil
}

func applyInPlace(stmt DDLStatement, state *SchemaModel) error {
	switch s := stmt.(type) {
	case CreateTableStmt:
		return applyCreateTable(s, state)
	case DropTableStmt:
		return applyDropTable(s, state)
	case RenameTableStmt:
		return applyRenameTable(s, state)
	case SetTableSchemaStmt:
		return applySetTableSchema(s, state)
	case AlterTableStmt:
		return applyAlterTable(s, state)
	case CreateEnumStmt:
		return applyCreateEnum(s, state)
	case DropEnumStmt:
		return applyDropEnum(s, state)
	case AlterEnumAddValueStmt:
		return applyAlterEnumAddValue(s, state)
	case CreateIndexStmt:
		return applyCreateIndex(s, state)
	case DropIndexStmt:
		return applyDropIndex(s, state)
	case RenameIndexStmt:
		return applyRenameIndex(s, state)
	default:
		return &ApplyError{Kind: ErrUnsupportedDDLAction, Line: stmt.SourceLine(), Object: string(stmt.Kind())}
	}
}

func applyCreateTable(st CreateTableStmt, state *SchemaModel) error {
	key := CanonicalTableKey(st.Schema, st.Name)
	if _, exists := state.Tables[key]; exists {
		if st.IfNotExists {
			return nil
		}
		return &ApplyError{Kind: ErrTableAlreadyExists, Line: st.Line, Object: key}
	}
	tbl := NewTableModel(st.Schema, st.Name)
	tbl.IsPartitioned = st.IsPartitioned
	for _, spec := range st.Columns {
		if err := addColumnToTable(tbl, spec, st.Line, false); err != nil {
			return err
		}
	}
	for _, c := range st.Constraints {
		if err := applyTableConstraintSpec(tbl, c, st.Line); err != nil {
			return err
		}
	}
	state.Tables[key] = tbl
	return nil
}

func applyDropTable(st DropTableStmt, state *SchemaModel) error {
	for _, target := range st.Targets {
		key := CanonicalTableKey(target.Schema, target.Name)
		tbl, exists := state.Tables[key]
		if !exists {
			if st.IfExists {
				continue
			}
			return &ApplyError{Kind: ErrTableNotFound, Line: st.Line, Object: key}
		}
		if hasExternalFKToTable(state, key, tbl.Schema, tbl.Name) {
			if !st.Cascade {
				return &ApplyError{Kind: ErrDependentObjectsExist, Line: st.Line, Object: key}
			}
			removeFKsReferencingTable(state, tbl.Schema, tbl.Name)
		}
		delete(state.Tables, key)
	}
	return nil
}

func applyRenameTable(st RenameTableStmt, state *SchemaModel) error {
	oldKey := CanonicalTableKey(st.Schema, st.OldName)
	tbl, exists := state.Tables[oldKey]
	if !exists {
		if st.IfExists {
			return nil
		}
		return &ApplyError{Kind: ErrTableNotFound, Line: st.Line, Object: oldKey}
	}
	newName := NormalizePGIdentifier(st.NewName)
	newKey := CanonicalTableKey(tbl.Schema, newName)
	if newKey == oldKey {
		return nil
	}
	if _, dup := state.Tables[newKey]; dup {
		return &ApplyError{Kind: ErrTableAlreadyExists, Line: st.Line, Object: newKey}
	}
	oldSchema, oldName := tbl.Schema, tbl.Name
	delete(state.Tables, oldKey)
	tbl.Name = newName
	state.Tables[newKey] = tbl
	retargetFKsForTable(state, oldSchema, oldName, tbl.Schema, tbl.Name)
	return nil
}

func applySetTableSchema(st SetTableSchemaStmt, state *SchemaModel) error {
	oldKey := CanonicalTableKey(st.OldSchema, st.Name)
	tbl, exists := state.Tables[oldKey]
	if !exists {
		if st.IfExists {
			return nil
		}
		return &ApplyError{Kind: ErrTableNotFound, Line: st.Line, Object: oldKey}
	}
	newSchema := CanonicalSchemaName(st.NewSchema)
	newKey := CanonicalTableKey(newSchema, tbl.Name)
	if newKey == oldKey {
		return nil
	}
	if _, dup := state.Tables[newKey]; dup {
		return &ApplyError{Kind: ErrTableAlreadyExists, Line: st.Line, Object: newKey}
	}
	oldSchema, oldName := tbl.Schema, tbl.Name
	delete(state.Tables, oldKey)
	tbl.Schema = newSchema
	state.Tables[newKey] = tbl
	retargetFKsForTable(state, oldSchema, oldName, tbl.Schema, tbl.Name)
	return nil
}

func applyCreateEnum(st CreateEnumStmt, state *SchemaModel) error {
	key := CanonicalTableKey(st.Schema, st.Name)
	if _, exists := state.Enums[key]; exists {
		if st.IfNotExists {
			return nil
		}
		return &ApplyError{Kind: ErrEnumAlreadyExists, Line: st.Line, Object: key}
	}
	state.Enums[key] = EnumModel{
		Schema: CanonicalSchemaName(st.Schema),
		Name:   NormalizePGIdentifier(st.Name),
		Values: slices.Clone(st.Values),
	}
	return nil
}

func applyDropEnum(st DropEnumStmt, state *SchemaModel) error {
	for _, name := range st.Names {
		key := CanonicalTableKey(st.Schema, name)
		if _, exists := state.Enums[key]; !exists {
			if st.IfExists {
				continue
			}
			return &ApplyError{Kind: ErrEnumNotFound, Line: st.Line, Object: key}
		}
		delete(state.Enums, key)
	}
	return nil
}

func applyAlterEnumAddValue(st AlterEnumAddValueStmt, state *SchemaModel) error {
	key := CanonicalTableKey(st.Schema, st.Name)
	enum, exists := state.Enums[key]
	if !exists {
		return &ApplyError{Kind: ErrEnumNotFound, Line: st.Line, Object: key}
	}
	if slices.Contains(enum.Values, st.NewValue) {
		if st.IfNotExists {
			return nil
		}
		return &ApplyError{Kind: ErrEnumAlreadyExists, Line: st.Line, Object: key}
	}
	vals := slices.Clone(enum.Values)
	if idx := slices.Index(vals, st.BeforeValue); st.BeforeValue != "" && idx >= 0 {
		enum.Values = slices.Insert(vals, idx, st.NewValue)
	} else if idx := slices.Index(vals, st.AfterValue); st.AfterValue != "" && idx >= 0 {
		enum.Values = slices.Insert(vals, idx+1, st.NewValue)
	} else {
		enum.Values = append(vals, st.NewValue)
	}
	state.Enums[key] = enum
	return nil
}

func hasExternalFKToTable(state *SchemaModel, tableKey, schema, name string) bool {
	for k, other := range state.Tables {
		if k == tableKey {
			continue
		}
		for _, fk := range other.ForeignKeys {
			if fk.RefSchema == schema && fk.RefTable == name {
				return true
			}
		}
	}
	return false
}

func removeFKsReferencingTable(state *SchemaModel, schema, name string) {
	for _, other := range state.Tables {
		for fkName, fk := range other.ForeignKeys {
			if fk.RefSchema == schema && fk.RefTable == name {
				delete(other.ForeignKeys, fkName)
			}
		}
	}
}

func retargetFKsForTable(state *SchemaModel, oldSchema, oldName, newSchema, newName string) {
	for _, other := range state.Tables {
		for _, fk := range other.ForeignKeys {
			if fk.RefSchema == oldSchema && fk.RefTable == oldName {
				fk.RefSchema = newSchema
				fk.RefTable = newName
			}
		}
	}
}
