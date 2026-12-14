package domain

import (
	"slices"
	"strings"
)

const (
	ErrConstraintAlreadyExists ApplyErrorKind = "constraint_already_exists"
	ErrConstraintNotFound      ApplyErrorKind = "constraint_not_found"
	ErrIndexAlreadyExists      ApplyErrorKind = "index_already_exists"
	ErrIndexNotFound           ApplyErrorKind = "index_not_found"
	ErrInvalidConstraint       ApplyErrorKind = "invalid_constraint"
)

func applyAlterConstraintAction(tbl *TableModel, act AlterTableAction, line int, state *SchemaModel) error {
	switch act.Kind {
	case AlterAddConstraint:
		return applyTableConstraintSpec(tbl, act.Constraint, line)
	case AlterDropConstraint:
		return dropConstraintFromTable(tbl, act, line, state)
	case AlterRenameConstraint:
		return renameConstraintInTable(tbl, act, line)
	default:
		return &ApplyError{Kind: ErrUnsupportedDDLAction, Line: line, Object: string(act.Kind)}
	}
}

func applyTableConstraintSpec(tbl *TableModel, spec TableConstraintSpec, line int) error {
	cols := normalizeIdentifierSlice(spec.Columns)
	if len(cols) == 0 {
		return &ApplyError{Kind: ErrInvalidConstraint, Line: line, Object: tbl.Name}
	}
	for _, c := range cols {
		if _, ok := tbl.Columns[c]; !ok {
			return &ApplyError{Kind: ErrColumnNotFound, Line: line, Object: tbl.Name + "." + c}
		}
	}
	name := NormalizePGIdentifier(spec.Name)
	if name == "" {
		name = defaultConstraintName(tbl.Name, spec.Kind, cols)
	}
	if hasConstraintName(tbl, name) {
		return &ApplyError{Kind: ErrConstraintAlreadyExists, Line: line, Object: tbl.Name + "." + name}
	}
	return installConstraintOnTable(tbl, spec, name, cols, line)
}

func installConstraintOnTable(tbl *TableModel, spec TableConstraintSpec, name string, cols []string, line int) error {
	switch spec.Kind {
	case ConstraintPrimaryKey:
		if tbl.PrimaryKey != nil {
			return &ApplyError{Kind: ErrConstraintAlreadyExists, Line: line, Object: tbl.Name + "." + name}
		}
		tbl.PrimaryKey = &PrimaryKeyModel{Name: name, Columns: cols}
		for _, c := range cols {
			tbl.Columns[c].NotNull = true
		}
		return nil
	case ConstraintUnique:
		tbl.UniqueConstraints[name] = &UniqueConstraintModel{
			Name: name, Columns: cols, NullsNotDistinct: spec.NullsNotDistinct,
		}
		return nil
	case ConstraintForeignKey:
		refTable := NormalizePGIdentifier(spec.RefTable)
		refCols := normalizeIdentifierSlice(spec.RefColumns)
		if refTable == "" || len(refCols) == 0 {
			return &ApplyError{Kind: ErrInvalidConstraint, Line: line, Object: tbl.Name + "." + name}
		}
		tbl.ForeignKeys[name] = &ForeignKeyModel{
			Name: name, Columns: cols, RefSchema: CanonicalSchemaName(spec.RefSchema),
			RefTable: refTable, RefColumns: refCols,
			OnDelete: NormalizeFKAction(spec.OnDelete), OnUpdate: NormalizeFKAction(spec.OnUpdate),
		}
		return nil
	default:
		return &ApplyError{Kind: ErrInvalidConstraint, Line: line, Object: tbl.Name}
	}
}

func dropConstraintFromTable(tbl *TableModel, act AlterTableAction, line int, state *SchemaModel) error {
	name := NormalizePGIdentifier(act.ConstraintName)
	if tbl.PrimaryKey != nil && tbl.PrimaryKey.Name == name {
		if err := checkAndCleanConstraintFKDeps(state, tbl, tbl.PrimaryKey.Columns, act.Cascade, line); err != nil {
			return err
		}
		tbl.PrimaryKey = nil
		return nil
	}
	if uq, ok := tbl.UniqueConstraints[name]; ok {
		if err := checkAndCleanConstraintFKDeps(state, tbl, uq.Columns, act.Cascade, line); err != nil {
			return err
		}
		delete(tbl.UniqueConstraints, name)
		return nil
	}
	if _, ok := tbl.ForeignKeys[name]; ok {
		delete(tbl.ForeignKeys, name)
		return nil
	}
	if act.IfExists {
		return nil
	}
	return &ApplyError{Kind: ErrConstraintNotFound, Line: line, Object: tbl.Name + "." + name}
}

func renameConstraintInTable(tbl *TableModel, act AlterTableAction, line int) error {
	oldName, newName := NormalizePGIdentifier(act.ConstraintName), NormalizePGIdentifier(act.NewName)
	if !hasConstraintName(tbl, oldName) {
		return &ApplyError{Kind: ErrConstraintNotFound, Line: line, Object: tbl.Name + "." + oldName}
	}
	if oldName == newName {
		return nil
	}
	if hasConstraintName(tbl, newName) {
		return &ApplyError{Kind: ErrConstraintAlreadyExists, Line: line, Object: tbl.Name + "." + newName}
	}
	if tbl.PrimaryKey != nil && tbl.PrimaryKey.Name == oldName {
		tbl.PrimaryKey.Name = newName
		return nil
	}
	if uq, ok := tbl.UniqueConstraints[oldName]; ok {
		delete(tbl.UniqueConstraints, oldName)
		uq.Name = newName
		tbl.UniqueConstraints[newName] = uq
		return nil
	}
	if fk, ok := tbl.ForeignKeys[oldName]; ok {
		delete(tbl.ForeignKeys, oldName)
		fk.Name = newName
		tbl.ForeignKeys[newName] = fk
	}
	return nil
}

func hasConstraintName(tbl *TableModel, name string) bool {
	if tbl.PrimaryKey != nil && tbl.PrimaryKey.Name == name {
		return true
	}
	if _, ok := tbl.UniqueConstraints[name]; ok {
		return true
	}
	_, ok := tbl.ForeignKeys[name]
	return ok
}

func defaultConstraintName(tblName string, kind TableConstraintKind, cols []string) string {
	switch kind {
	case ConstraintPrimaryKey:
		return tblName + "_pkey"
	case ConstraintUnique:
		return tblName + "_" + strings.Join(cols, "_") + "_key"
	case ConstraintForeignKey:
		return tblName + "_" + strings.Join(cols, "_") + "_fkey"
	default:
		return tblName + "_con"
	}
}

func checkAndCleanConstraintFKDeps(state *SchemaModel, tbl *TableModel, cols []string, cascade bool, line int) error {
	selfKey := CanonicalTableKey(tbl.Schema, tbl.Name)
	for k, other := range state.Tables {
		for fkName, fk := range other.ForeignKeys {
			if fk.RefSchema != tbl.Schema || fk.RefTable != tbl.Name || !slicesOverlap(fk.RefColumns, cols) {
				continue
			}
			if k != selfKey && !cascade {
				return &ApplyError{Kind: ErrDependentObjectsExist, Line: line, Object: tbl.Name}
			}
			delete(other.ForeignKeys, fkName)
		}
	}
	return nil
}

func slicesOverlap(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}
