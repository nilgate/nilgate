package infrastructure

import (
	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
	pg_query "github.com/pganalyze/pg_query_go/v6"
)

func mapCreateStmt(file string, line int, st *pg_query.CreateStmt) []domain.ClassifiedStatementInput {
	rel := st.GetRelation()
	if len(st.GetInhRelations()) > 0 {
		if st.GetPartbound() != nil {
			childKey := domain.CanonicalTableKey(rel.GetSchemaname(), rel.GetRelname())
			return []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "CreatePartitionChildStmt", SubKind: childKey}}
		}
		return []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "CreateTableInheritsStmt"}}
	}
	create := domain.CreateTableStmt{
		Line:          line,
		Schema:        rel.GetSchemaname(),
		Name:          rel.GetRelname(),
		IfNotExists:   st.GetIfNotExists(),
		IsPartitioned: st.GetPartspec() != nil,
	}
	var extraInputs []domain.ClassifiedStatementInput
	for _, elt := range st.GetTableElts() {
		switch e := elt.Node.(type) {
		case *pg_query.Node_TableLikeClause:
			return []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "CreateTableLikeStmt"}}
		case *pg_query.Node_ColumnDef:
			colSpec, inlineCons, hasCheck := mapColumnDef(e.ColumnDef)
			create.Columns = append(create.Columns, colSpec)
			create.Constraints = append(create.Constraints, inlineCons...)
			if hasCheck {
				extraInputs = append(extraInputs, domain.ClassifiedStatementInput{File: file, Line: line, RawTag: "AlterTableCheckConstraintStmt"})
			}
		case *pg_query.Node_Constraint:
			conSpec, isCheck, supported := mapTableConstraintNode(e.Constraint)
			if isCheck {
				extraInputs = append(extraInputs, domain.ClassifiedStatementInput{File: file, Line: line, RawTag: "AlterTableCheckConstraintStmt"})
			} else if supported {
				create.Constraints = append(create.Constraints, conSpec)
			}
		}
	}
	out := make([]domain.ClassifiedStatementInput, 0, 1+len(extraInputs))
	out = append(out, domain.ClassifiedStatementInput{File: file, Line: line, Stmt: create})
	return append(out, extraInputs...)
}

func mapColumnDef(def *pg_query.ColumnDef) (domain.ColumnSpec, []domain.TableConstraintSpec, bool) {
	spec := domain.ColumnSpec{
		Name:    def.GetColname(),
		RawType: renderPGTypeName(def.GetTypeName()),
	}
	var extraCons []domain.TableConstraintSpec
	hasCheck := false
	for _, cNode := range def.GetConstraints() {
		c := cNode.GetConstraint()
		if c == nil {
			continue
		}
		switch c.GetContype() {
		case pg_query.ConstrType_CONSTR_NOTNULL:
			spec.NotNull = true
		case pg_query.ConstrType_CONSTR_DEFAULT:
			spec.HasDefault = true
			spec.RawDefault = renderPGExpr(c.GetRawExpr())
		case pg_query.ConstrType_CONSTR_PRIMARY:
			spec.PrimaryKey = true
		case pg_query.ConstrType_CONSTR_UNIQUE:
			spec.Unique = true
		case pg_query.ConstrType_CONSTR_IDENTITY:
			spec.IsIdentity = true
			spec.IdentityAlways = c.GetGeneratedWhen() == "a"
			spec.NotNull = true
		case pg_query.ConstrType_CONSTR_FOREIGN:
			fkSpec := mapForeignConstraintNode(c, []string{def.GetColname()})
			extraCons = append(extraCons, fkSpec)
		case pg_query.ConstrType_CONSTR_CHECK:
			hasCheck = true
		}
	}
	return spec, extraCons, hasCheck
}

func mapTableConstraintNode(c *pg_query.Constraint) (domain.TableConstraintSpec, bool, bool) {
	if c == nil {
		return domain.TableConstraintSpec{}, false, false
	}
	switch c.GetContype() {
	case pg_query.ConstrType_CONSTR_PRIMARY:
		return domain.TableConstraintSpec{
			Kind: domain.ConstraintPrimaryKey, Name: c.GetConname(), Columns: extractStringList(c.GetKeys()),
		}, false, true
	case pg_query.ConstrType_CONSTR_UNIQUE:
		return domain.TableConstraintSpec{
			Kind: domain.ConstraintUnique, Name: c.GetConname(),
			Columns: extractStringList(c.GetKeys()), NullsNotDistinct: c.GetNullsNotDistinct(),
		}, false, true
	case pg_query.ConstrType_CONSTR_FOREIGN:
		return mapForeignConstraintNode(c, extractStringList(c.GetFkAttrs())), false, true
	case pg_query.ConstrType_CONSTR_CHECK:
		return domain.TableConstraintSpec{}, true, false
	default:
		return domain.TableConstraintSpec{}, false, false
	}
}

func mapForeignConstraintNode(c *pg_query.Constraint, cols []string) domain.TableConstraintSpec {
	pkt := c.GetPktable()
	return domain.TableConstraintSpec{
		Kind:       domain.ConstraintForeignKey,
		Name:       c.GetConname(),
		Columns:    cols,
		RefSchema:  pkt.GetSchemaname(),
		RefTable:   pkt.GetRelname(),
		RefColumns: extractStringList(c.GetPkAttrs()),
		OnDelete:   mapFKActionCode(c.GetFkDelAction()),
		OnUpdate:   mapFKActionCode(c.GetFkUpdAction()),
	}
}

func mapAlterTableStmt(file string, line int, st *pg_query.AlterTableStmt) []domain.ClassifiedStatementInput {
	if st.GetObjtype() == pg_query.ObjectType_OBJECT_INDEX {
		return mapAlterIndexAttachPartition(file, line, st)
	}
	if st.GetObjtype() != pg_query.ObjectType_OBJECT_TABLE {
		return []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "AlterTableUnsupportedAction"}}
	}
	rel := st.GetRelation()
	var actions []domain.AlterTableAction
	var out []domain.ClassifiedStatementInput

	for _, cmdNode := range st.GetCmds() {
		cmd := cmdNode.GetAlterTableCmd()
		if cmd == nil {
			continue
		}
		acts, extra := mapAlterTableCmd(file, line, cmd)
		actions = append(actions, acts...)
		out = append(out, extra...)
	}
	if len(actions) > 0 {
		alterStmt := domain.AlterTableStmt{
			Line: line, Schema: rel.GetSchemaname(), Name: rel.GetRelname(),
			IfExists: st.GetMissingOk(), Actions: actions,
		}
		out = append([]domain.ClassifiedStatementInput{{File: file, Line: line, Stmt: alterStmt}}, out...)
	}
	return out
}

func mapAlterTableCmd(file string, line int, cmd *pg_query.AlterTableCmd) ([]domain.AlterTableAction, []domain.ClassifiedStatementInput) {
	cascade := cmd.GetBehavior() == pg_query.DropBehavior_DROP_CASCADE
	switch cmd.GetSubtype() {
	case pg_query.AlterTableType_AT_AddColumn:
		colSpec, inlineCons, hasCheck := mapColumnDef(cmd.GetDef().GetColumnDef())
		acts := []domain.AlterTableAction{{Kind: domain.AlterAddColumn, Column: colSpec, IfNotExists: cmd.GetMissingOk()}}
		for _, c := range inlineCons {
			acts = append(acts, domain.AlterTableAction{Kind: domain.AlterAddConstraint, Constraint: c})
		}
		var extra []domain.ClassifiedStatementInput
		if hasCheck {
			extra = append(extra, domain.ClassifiedStatementInput{File: file, Line: line, RawTag: "AlterTableCheckConstraintStmt"})
		}
		return acts, extra
	case pg_query.AlterTableType_AT_DropColumn:
		return []domain.AlterTableAction{{Kind: domain.AlterDropColumn, ColumnName: cmd.GetName(), IfExists: cmd.GetMissingOk(), Cascade: cascade}}, nil
	case pg_query.AlterTableType_AT_AlterColumnType:
		newType := renderPGTypeName(cmd.GetDef().GetColumnDef().GetTypeName())
		return []domain.AlterTableAction{{Kind: domain.AlterColumnType, ColumnName: cmd.GetName(), NewType: newType}}, nil
	case pg_query.AlterTableType_AT_SetNotNull:
		return []domain.AlterTableAction{{Kind: domain.AlterSetNotNull, ColumnName: cmd.GetName()}}, nil
	case pg_query.AlterTableType_AT_DropNotNull:
		return []domain.AlterTableAction{{Kind: domain.AlterDropNotNull, ColumnName: cmd.GetName()}}, nil
	case pg_query.AlterTableType_AT_ColumnDefault:
		if cmd.GetDef() == nil {
			return []domain.AlterTableAction{{Kind: domain.AlterDropDefault, ColumnName: cmd.GetName()}}, nil
		}
		return []domain.AlterTableAction{{Kind: domain.AlterSetDefault, ColumnName: cmd.GetName(), RawDefault: renderPGExpr(cmd.GetDef())}}, nil
	case pg_query.AlterTableType_AT_AddConstraint:
		conSpec, isCheck, supported := mapTableConstraintNode(cmd.GetDef().GetConstraint())
		if isCheck {
			return nil, []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "AlterTableCheckConstraintStmt"}}
		}
		if supported {
			return []domain.AlterTableAction{{Kind: domain.AlterAddConstraint, Constraint: conSpec}}, nil
		}
		return nil, []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "AlterTableUnsupportedAction"}}
	case pg_query.AlterTableType_AT_DropConstraint:
		return []domain.AlterTableAction{{Kind: domain.AlterDropConstraint, ConstraintName: cmd.GetName(), IfExists: cmd.GetMissingOk(), Cascade: cascade}}, nil
	case pg_query.AlterTableType_AT_ValidateConstraint:
		return nil, []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "AlterTableValidateConstraintStmt"}}
	case pg_query.AlterTableType_AT_EnableRowSecurity, pg_query.AlterTableType_AT_DisableRowSecurity,
		pg_query.AlterTableType_AT_ForceRowSecurity, pg_query.AlterTableType_AT_NoForceRowSecurity:
		return nil, []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "AlterTableRLSStmt"}}
	default:
		return nil, []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "AlterTableUnsupportedAction"}}
	}
}

func mapAlterIndexAttachPartition(file string, line int, st *pg_query.AlterTableStmt) []domain.ClassifiedStatementInput {
	cmds := st.GetCmds()
	if len(cmds) == 0 {
		return []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "AlterTableUnsupportedAction"}}
	}
	out := make([]domain.ClassifiedStatementInput, 0, len(cmds))
	for _, cmdNode := range cmds {
		cmd := cmdNode.GetAlterTableCmd()
		if cmd == nil || cmd.GetSubtype() != pg_query.AlterTableType_AT_AttachPartition {
			return []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "AlterTableUnsupportedAction"}}
		}
		childKey := ""
		if pcmd := cmd.GetDef().GetPartitionCmd(); pcmd != nil && pcmd.GetName() != nil {
			childKey = domain.CanonicalTableKey(pcmd.GetName().GetSchemaname(), pcmd.GetName().GetRelname())
		}
		out = append(out, domain.ClassifiedStatementInput{
			File: file, Line: line, RawTag: "AlterIndexAttachPartitionStmt", SubKind: childKey,
		})
	}
	return out
}
