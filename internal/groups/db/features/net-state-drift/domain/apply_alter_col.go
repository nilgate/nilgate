package domain

import "slices"

func applyAlterTable(st AlterTableStmt, state *SchemaModel) error {
	key := CanonicalTableKey(st.Schema, st.Name)
	tbl, exists := state.Tables[key]
	if !exists {
		if st.IfExists {
			return nil
		}
		return &ApplyError{Kind: ErrTableNotFound, Line: st.Line, Object: key}
	}
	for _, act := range st.Actions {
		if err := applyAlterAction(tbl, act, st.Line, state); err != nil {
			return err
		}
	}
	return nil
}

func applyAlterAction(tbl *TableModel, act AlterTableAction, line int, state *SchemaModel) error {
	switch act.Kind {
	case AlterAddColumn:
		return addColumnToTable(tbl, act.Column, line, act.IfNotExists)
	case AlterDropColumn:
		return dropColumnFromTable(tbl, act, line, state)
	case AlterRenameColumn:
		return renameColumnInTable(tbl, act, line, state)
	case AlterColumnType:
		return alterColumnType(tbl, act, line)
	case AlterSetNotNull, AlterDropNotNull, AlterSetDefault, AlterDropDefault:
		return alterColumnNullOrDefault(tbl, act, line)
	default:
		return &ApplyError{Kind: ErrUnsupportedDDLAction, Line: line, Object: string(act.Kind)}
	}
}

func addColumnToTable(tbl *TableModel, spec ColumnSpec, line int, ifNotExists bool) error {
	colName := NormalizePGIdentifier(spec.Name)
	if _, exists := tbl.Columns[colName]; exists {
		if ifNotExists {
			return nil
		}
		return &ApplyError{Kind: ErrColumnAlreadyExists, Line: line, Object: tbl.Name + "." + colName}
	}
	col := CanonicalizeColumnSpec(tbl.Schema, tbl.Name, spec.Name, spec.RawType, spec.NotNull, spec.HasDefault, spec.RawDefault)
	col.IsIdentity, col.IdentityAlways = spec.IsIdentity, spec.IdentityAlways
	if spec.PrimaryKey {
		col.NotNull = true
		tbl.PrimaryKey = &PrimaryKeyModel{Name: tbl.Name + "_pkey", Columns: []string{col.Name}}
	}
	tbl.Columns[col.Name] = &col
	tbl.ColumnOrder = append(tbl.ColumnOrder, col.Name)
	if spec.Unique {
		uqName := tbl.Name + "_" + col.Name + "_key"
		tbl.UniqueConstraints[uqName] = &UniqueConstraintModel{Name: uqName, Columns: []string{col.Name}}
	}
	return nil
}

func dropColumnFromTable(tbl *TableModel, act AlterTableAction, line int, state *SchemaModel) error {
	colName := NormalizePGIdentifier(act.ColumnName)
	if _, exists := tbl.Columns[colName]; !exists {
		if act.IfExists {
			return nil
		}
		return &ApplyError{Kind: ErrColumnNotFound, Line: line, Object: tbl.Name + "." + colName}
	}
	if err := checkAndCleanColumnFKDeps(state, tbl, colName, act.Cascade, line); err != nil {
		return err
	}
	delete(tbl.Columns, colName)
	if idx := slices.Index(tbl.ColumnOrder, colName); idx >= 0 {
		tbl.ColumnOrder = slices.Delete(tbl.ColumnOrder, idx, idx+1)
	}
	pruneLocalColumnRefs(tbl, colName)
	return nil
}

func renameColumnInTable(tbl *TableModel, act AlterTableAction, line int, state *SchemaModel) error {
	oldCol, newCol := NormalizePGIdentifier(act.ColumnName), NormalizePGIdentifier(act.NewName)
	col, exists := tbl.Columns[oldCol]
	if !exists {
		return &ApplyError{Kind: ErrColumnNotFound, Line: line, Object: tbl.Name + "." + oldCol}
	}
	if oldCol == newCol {
		return nil
	}
	if _, dup := tbl.Columns[newCol]; dup {
		return &ApplyError{Kind: ErrColumnAlreadyExists, Line: line, Object: tbl.Name + "." + newCol}
	}
	delete(tbl.Columns, oldCol)
	col.Name = newCol
	tbl.Columns[newCol] = col
	if idx := slices.Index(tbl.ColumnOrder, oldCol); idx >= 0 {
		tbl.ColumnOrder[idx] = newCol
	}
	renameColumnReferences(state, tbl, oldCol, newCol)
	return nil
}

func alterColumnType(tbl *TableModel, act AlterTableAction, line int) error {
	colName := NormalizePGIdentifier(act.ColumnName)
	col, exists := tbl.Columns[colName]
	if !exists {
		return &ApplyError{Kind: ErrColumnNotFound, Line: line, Object: tbl.Name + "." + colName}
	}
	col.CanonicalType = NormalizePGType(act.NewType).CanonicalType
	if col.HasDefault && col.CanonicalDefault != "" && isIntegerType(col.CanonicalType) {
		col.CanonicalDefault = normalizeNextvalDefault(tbl.Schema, col.CanonicalDefault)
	}
	return nil
}

func alterColumnNullOrDefault(tbl *TableModel, act AlterTableAction, line int) error {
	colName := NormalizePGIdentifier(act.ColumnName)
	col, exists := tbl.Columns[colName]
	if !exists {
		return &ApplyError{Kind: ErrColumnNotFound, Line: line, Object: tbl.Name + "." + colName}
	}
	switch act.Kind {
	case AlterSetNotNull:
		col.NotNull = true
	case AlterDropNotNull:
		col.NotNull = false
	case AlterSetDefault:
		col.HasDefault = true
		col.CanonicalDefault = NormalizeDefaultExpr(act.RawDefault)
		if isIntegerType(col.CanonicalType) {
			col.CanonicalDefault = normalizeNextvalDefault(tbl.Schema, col.CanonicalDefault)
		}
	case AlterDropDefault:
		col.HasDefault, col.CanonicalDefault = false, ""
	}
	return nil
}

func applyTableConstraintSpec(tbl *TableModel, spec TableConstraintSpec) {
	cols, name := normalizeIdentifierSlice(spec.Columns), NormalizePGIdentifier(spec.Name)
	switch spec.Kind {
	case ConstraintPrimaryKey:
		if name == "" {
			name = tbl.Name + "_pkey"
		}
		tbl.PrimaryKey = &PrimaryKeyModel{Name: name, Columns: cols}
		for _, c := range cols {
			if col, ok := tbl.Columns[c]; ok {
				col.NotNull = true
			}
		}
	case ConstraintUnique:
		if name == "" && len(cols) > 0 {
			name = tbl.Name + "_" + cols[0] + "_key"
		}
		tbl.UniqueConstraints[name] = &UniqueConstraintModel{Name: name, Columns: cols, NullsNotDistinct: spec.NullsNotDistinct}
	case ConstraintForeignKey:
		if name == "" && len(cols) > 0 {
			name = tbl.Name + "_" + cols[0] + "_fkey"
		}
		tbl.ForeignKeys[name] = &ForeignKeyModel{
			Name: name, Columns: cols, RefSchema: CanonicalSchemaName(spec.RefSchema),
			RefTable: NormalizePGIdentifier(spec.RefTable), RefColumns: normalizeIdentifierSlice(spec.RefColumns),
			OnDelete: NormalizeFKAction(spec.OnDelete), OnUpdate: NormalizeFKAction(spec.OnUpdate),
		}
	}
}

func pruneLocalColumnRefs(tbl *TableModel, colName string) {
	if tbl.PrimaryKey != nil && slices.Contains(tbl.PrimaryKey.Columns, colName) {
		tbl.PrimaryKey = nil
	}
	for name, uq := range tbl.UniqueConstraints {
		if slices.Contains(uq.Columns, colName) {
			delete(tbl.UniqueConstraints, name)
		}
	}
	for name, fk := range tbl.ForeignKeys {
		if slices.Contains(fk.Columns, colName) {
			delete(tbl.ForeignKeys, name)
		}
	}
	for name, idx := range tbl.Indexes {
		if slices.ContainsFunc(idx.Keys, func(k IndexKey) bool { return k.Column == colName }) {
			delete(tbl.Indexes, name)
		}
	}
}

func renameColumnReferences(state *SchemaModel, tbl *TableModel, oldCol, newCol string) {
	if tbl.PrimaryKey != nil {
		replaceStringInSlice(tbl.PrimaryKey.Columns, oldCol, newCol)
	}
	for _, uq := range tbl.UniqueConstraints {
		replaceStringInSlice(uq.Columns, oldCol, newCol)
	}
	for _, fk := range tbl.ForeignKeys {
		replaceStringInSlice(fk.Columns, oldCol, newCol)
	}
	for _, idx := range tbl.Indexes {
		for i := range idx.Keys {
			if idx.Keys[i].Column == oldCol {
				idx.Keys[i].Column = newCol
			}
		}
	}
	for _, other := range state.Tables {
		for _, fk := range other.ForeignKeys {
			if fk.RefSchema == tbl.Schema && fk.RefTable == tbl.Name {
				replaceStringInSlice(fk.RefColumns, oldCol, newCol)
			}
		}
	}
}

func checkAndCleanColumnFKDeps(state *SchemaModel, tbl *TableModel, colName string, cascade bool, line int) error {
	selfKey := CanonicalTableKey(tbl.Schema, tbl.Name)
	for k, other := range state.Tables {
		for fkName, fk := range other.ForeignKeys {
			if fk.RefSchema != tbl.Schema || fk.RefTable != tbl.Name || !slices.Contains(fk.RefColumns, colName) {
				continue
			}
			if k != selfKey && !cascade {
				return &ApplyError{Kind: ErrDependentObjectsExist, Line: line, Object: tbl.Name + "." + colName}
			}
			delete(other.ForeignKeys, fkName)
		}
	}
	return nil
}

func normalizeIdentifierSlice(raw []string) []string {
	out := make([]string, len(raw))
	for i, s := range raw {
		out[i] = NormalizePGIdentifier(s)
	}
	return out
}

func replaceStringInSlice(items []string, oldVal, newVal string) {
	for i, v := range items {
		if v == oldVal {
			items[i] = newVal
		}
	}
}

func isIntegerType(t string) bool { return t == "integer" || t == "bigint" || t == "smallint" }
