package infrastructure

import (
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
	pg_query "github.com/pganalyze/pg_query_go/v6"
)

func mapRenameStmt(file string, line int, st *pg_query.RenameStmt) []domain.ClassifiedStatementInput {
	rel := st.GetRelation()
	switch st.GetRenameType() {
	case pg_query.ObjectType_OBJECT_TABLE:
		return []domain.ClassifiedStatementInput{{
			File: file, Line: line,
			Stmt: domain.RenameTableStmt{
				Line: line, Schema: rel.GetSchemaname(), OldName: rel.GetRelname(),
				NewName: st.GetNewname(), IfExists: st.GetMissingOk(),
			},
		}}
	case pg_query.ObjectType_OBJECT_COLUMN:
		return []domain.ClassifiedStatementInput{{
			File: file, Line: line,
			Stmt: domain.AlterTableStmt{
				Line: line, Schema: rel.GetSchemaname(), Name: rel.GetRelname(), IfExists: st.GetMissingOk(),
				Actions: []domain.AlterTableAction{{Kind: domain.AlterRenameColumn, ColumnName: st.GetSubname(), NewName: st.GetNewname()}},
			},
		}}
	case pg_query.ObjectType_OBJECT_TABCONSTRAINT:
		return []domain.ClassifiedStatementInput{{
			File: file, Line: line,
			Stmt: domain.AlterTableStmt{
				Line: line, Schema: rel.GetSchemaname(), Name: rel.GetRelname(), IfExists: st.GetMissingOk(),
				Actions: []domain.AlterTableAction{{Kind: domain.AlterRenameConstraint, ConstraintName: st.GetSubname(), NewName: st.GetNewname()}},
			},
		}}
	case pg_query.ObjectType_OBJECT_INDEX:
		schema, oldName := rel.GetSchemaname(), rel.GetRelname()
		if oldName == "" {
			schema, oldName = extractQualifiedName(st.GetObject().GetList().GetItems())
		}
		return []domain.ClassifiedStatementInput{{
			File: file, Line: line,
			Stmt: domain.RenameIndexStmt{
				Line: line, Schema: schema, OldName: oldName, NewName: st.GetNewname(), IfExists: st.GetMissingOk(),
			},
		}}
	default:
		return []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "RenameStmtUnsupported"}}
	}
}

func mapAlterObjectSchemaStmt(file string, line int, st *pg_query.AlterObjectSchemaStmt) []domain.ClassifiedStatementInput {
	if st.GetObjectType() != pg_query.ObjectType_OBJECT_TABLE {
		return []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "AlterObjectSchemaUnsupported"}}
	}
	rel := st.GetRelation()
	return []domain.ClassifiedStatementInput{{
		File: file, Line: line,
		Stmt: domain.SetTableSchemaStmt{
			Line: line, OldSchema: rel.GetSchemaname(), Name: rel.GetRelname(),
			NewSchema: st.GetNewschema(), IfExists: st.GetMissingOk(),
		},
	}}
}

func mapIndexStmt(file string, line int, st *pg_query.IndexStmt) []domain.ClassifiedStatementInput {
	rel := st.GetRelation()
	keys := make([]domain.IndexKey, 0, len(st.GetIndexParams()))
	for _, pNode := range st.GetIndexParams() {
		elem := pNode.GetIndexElem()
		if elem == nil {
			continue
		}
		isExpr := elem.GetName() == "" && elem.GetExpr() != nil
		val := elem.GetName()
		if isExpr {
			val = renderPGExpr(elem.GetExpr())
		}
		asc := elem.GetOrdering() != pg_query.SortByDir_SORTBY_DESC
		nullsStr := ""
		switch elem.GetNullsOrdering() {
		case pg_query.SortByNulls_SORTBY_NULLS_FIRST:
			nullsStr = "first"
		case pg_query.SortByNulls_SORTBY_NULLS_LAST:
			nullsStr = "last"
		}
		_, opClass := extractQualifiedName(elem.GetOpclass())
		keys = append(keys, normalizeDrizzleIndexKey(val, isExpr, asc, false, false, nullsStr, opClass))
	}
	return []domain.ClassifiedStatementInput{{
		File: file, Line: line,
		Stmt: domain.CreateIndexStmt{
			Line: line, Name: st.GetIdxname(), Schema: rel.GetSchemaname(), Table: rel.GetRelname(),
			Unique: st.GetUnique(), Concurrently: st.GetConcurrent(), IfNotExists: st.GetIfNotExists(),
			Only: !rel.GetInh(), Method: st.GetAccessMethod(), Keys: keys,
			WherePredicate: renderPGExpr(st.GetWhereClause()),
		},
	}}
}

func mapDropStmt(file string, line int, st *pg_query.DropStmt) []domain.ClassifiedStatementInput {
	cascade := st.GetBehavior() == pg_query.DropBehavior_DROP_CASCADE
	switch st.GetRemoveType() {
	case pg_query.ObjectType_OBJECT_TABLE:
		targets := make([]domain.TableTarget, 0, len(st.GetObjects()))
		for _, obj := range st.GetObjects() {
			s, n := extractQualifiedName(obj.GetList().GetItems())
			targets = append(targets, domain.TableTarget{Schema: s, Name: n})
		}
		return []domain.ClassifiedStatementInput{{
			File: file, Line: line,
			Stmt: domain.DropTableStmt{Line: line, Targets: targets, IfExists: st.GetMissingOk(), Cascade: cascade},
		}}
	case pg_query.ObjectType_OBJECT_INDEX:
		targets := make([]domain.IndexTarget, 0, len(st.GetObjects()))
		for _, obj := range st.GetObjects() {
			s, n := extractQualifiedName(obj.GetList().GetItems())
			targets = append(targets, domain.IndexTarget{Schema: s, Name: n})
		}
		return []domain.ClassifiedStatementInput{{
			File: file, Line: line,
			Stmt: domain.DropIndexStmt{Line: line, Targets: targets, Concurrently: st.GetConcurrent(), IfExists: st.GetMissingOk(), Cascade: cascade},
		}}
	case pg_query.ObjectType_OBJECT_TYPE:
		return mapDropTypeObjects(file, line, st, cascade)
	default:
		return []domain.ClassifiedStatementInput{{
			File: file, Line: line, RawTag: "DropStmt", SubKind: dropObjectSubKind(st.GetRemoveType()),
		}}
	}
}

func mapDropTypeObjects(file string, line int, st *pg_query.DropStmt, cascade bool) []domain.ClassifiedStatementInput {
	out := make([]domain.ClassifiedStatementInput, 0, len(st.GetObjects()))
	for _, obj := range st.GetObjects() {
		var schema, name string
		if tn := obj.GetTypeName(); tn != nil {
			schema, name = extractQualifiedName(tn.GetNames())
		} else {
			schema, name = extractQualifiedName(obj.GetList().GetItems())
		}
		out = append(out, domain.ClassifiedStatementInput{
			File: file, Line: line,
			Stmt: domain.DropEnumStmt{Line: line, Schema: schema, Names: []string{name}, IfExists: st.GetMissingOk(), Cascade: cascade},
		})
	}
	return out
}

func dropObjectSubKind(objType pg_query.ObjectType) string {
	switch objType {
	case pg_query.ObjectType_OBJECT_TRIGGER:
		return "trigger"
	case pg_query.ObjectType_OBJECT_FUNCTION:
		return "function"
	case pg_query.ObjectType_OBJECT_PROCEDURE:
		return "procedure"
	case pg_query.ObjectType_OBJECT_EXTENSION:
		return "extension"
	case pg_query.ObjectType_OBJECT_SEQUENCE:
		return "sequence"
	case pg_query.ObjectType_OBJECT_VIEW:
		return "view"
	case pg_query.ObjectType_OBJECT_MATVIEW:
		return "matview"
	case pg_query.ObjectType_OBJECT_POLICY:
		return "policy"
	case pg_query.ObjectType_OBJECT_DOMAIN:
		return "domain"
	default:
		return "unknown"
	}
}

func mapCreateEnumStmt(file string, line int, st *pg_query.CreateEnumStmt) []domain.ClassifiedStatementInput {
	schema, name := extractQualifiedName(st.GetTypeName())
	return []domain.ClassifiedStatementInput{{
		File: file, Line: line,
		Stmt: domain.CreateEnumStmt{Line: line, Schema: schema, Name: name, Values: extractStringList(st.GetVals())},
	}}
}

func mapAlterEnumStmt(file string, line int, st *pg_query.AlterEnumStmt) []domain.ClassifiedStatementInput {
	if st.GetOldVal() != "" {
		return []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "AlterEnumRenameUnsupported"}}
	}
	schema, name := extractQualifiedName(st.GetTypeName())
	stmt := domain.AlterEnumAddValueStmt{
		Line: line, Schema: schema, Name: name, NewValue: st.GetNewVal(), IfNotExists: st.GetSkipIfNewValExists(),
	}
	if st.GetNewValNeighbor() != "" {
		if st.GetNewValIsAfter() {
			stmt.AfterValue = st.GetNewValNeighbor()
		} else {
			stmt.BeforeValue = st.GetNewValNeighbor()
		}
	}
	return []domain.ClassifiedStatementInput{{File: file, Line: line, Stmt: stmt}}
}

func splitInlineOpClassExpr(normExpr, existingOpClass string) (string, string, bool) {
	if strings.TrimSpace(existingOpClass) != "" {
		return "", "", false
	}
	parts := strings.Fields(normExpr)
	if len(parts) != 2 {
		return "", "", false
	}
	col, op := parts[0], parts[1]
	if !strings.HasSuffix(strings.ToLower(op), "_ops") {
		return "", "", false
	}
	if strings.ContainsAny(col, "(),+-*/='") || strings.ContainsAny(op, "(),+-*/='\"") {
		return "", "", false
	}
	return col, op, true
}
