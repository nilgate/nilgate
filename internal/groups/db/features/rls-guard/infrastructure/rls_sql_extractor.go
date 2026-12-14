package infrastructure

import (
	pg_query "github.com/pganalyze/pg_query_go/v6"

	"github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/domain"
	"github.com/nilgate/nilgate/internal/pgparse"
)

// ExtractRLSEventsFromSQL phân tích AST SQL PostgreSQL thành danh sách sự kiện miền RLS (CGO_ENABLED=0).
func ExtractRLSEventsFromSQL(filePath, sqlText string) ([]domain.RLSEvent, error) {
	parsed, err := pgparse.ParseSQL(sqlText)
	if err != nil {
		return nil, pgparse.SanitizeParseError(filePath, err)
	}
	var events []domain.RLSEvent
	for _, st := range parsed.Statements {
		span := domain.SourceSpan{
			File:      filePath,
			StartLine: st.Line,
			EndLine:   st.Line,
			Column:    st.Column,
		}
		events = append(events, extractStatementRLSEvents(st.Stmt, span)...)
	}
	return events, nil
}

func extractStatementRLSEvents(node *pg_query.Node, span domain.SourceSpan) []domain.RLSEvent {
	if node == nil {
		return nil
	}
	switch n := node.Node.(type) {
	case *pg_query.Node_CreateStmt:
		return extractCreateTableEvent(n.CreateStmt, span)
	case *pg_query.Node_DropStmt:
		return extractDropEvents(n.DropStmt, span)
	case *pg_query.Node_RenameStmt:
		return extractRenameEvent(n.RenameStmt, span)
	case *pg_query.Node_AlterObjectSchemaStmt:
		return extractSetSchemaEvent(n.AlterObjectSchemaStmt, span)
	case *pg_query.Node_AlterTableStmt:
		return extractAlterTableRLSEvents(n.AlterTableStmt, span)
	case *pg_query.Node_CreatePolicyStmt:
		return extractCreatePolicyEvent(n.CreatePolicyStmt, span)
	case *pg_query.Node_AlterPolicyStmt:
		return extractAlterPolicyEvent(n.AlterPolicyStmt, span)
	default:
		return nil
	}
}

func extractCreateTableEvent(st *pg_query.CreateStmt, span domain.SourceSpan) []domain.RLSEvent {
	rel := st.GetRelation()
	if rel == nil || rel.GetRelname() == "" {
		return nil
	}
	return []domain.RLSEvent{{
		Kind:             domain.EventCreateTable,
		Schema:           rel.GetSchemaname(),
		Table:            rel.GetRelname(),
		IsPartitionChild: st.GetPartbound() != nil,
		Span:             span,
	}}
}

func extractDropEvents(st *pg_query.DropStmt, span domain.SourceSpan) []domain.RLSEvent {
	var out []domain.RLSEvent
	switch st.GetRemoveType() {
	case pg_query.ObjectType_OBJECT_TABLE:
		for _, obj := range st.GetObjects() {
			list := obj.GetList()
			if list == nil {
				continue
			}
			parts := extractPGStringList(list.GetItems())
			schema, table := splitQualifiedTable(parts)
			if table != "" {
				out = append(out, domain.RLSEvent{Kind: domain.EventDropTable, Schema: schema, Table: table, Span: span})
			}
		}
	case pg_query.ObjectType_OBJECT_POLICY:
		for _, obj := range st.GetObjects() {
			list := obj.GetList()
			if list == nil {
				continue
			}
			parts := extractPGStringList(list.GetItems())
			if len(parts) < 2 {
				continue
			}
			policyName := parts[len(parts)-1]
			schema, table := splitQualifiedTable(parts[:len(parts)-1])
			if table != "" && policyName != "" {
				out = append(out, domain.RLSEvent{
					Kind:       domain.EventDropPolicy,
					Schema:     schema,
					Table:      table,
					PolicyName: policyName,
					Span:       span,
				})
			}
		}
	}
	return out
}

func extractRenameEvent(st *pg_query.RenameStmt, span domain.SourceSpan) []domain.RLSEvent {
	rel := st.GetRelation()
	if rel == nil || rel.GetRelname() == "" {
		return nil
	}
	switch st.GetRenameType() {
	case pg_query.ObjectType_OBJECT_TABLE:
		return []domain.RLSEvent{{
			Kind:     domain.EventRenameTable,
			Schema:   rel.GetSchemaname(),
			Table:    rel.GetRelname(),
			NewTable: st.GetNewname(),
			Span:     span,
		}}
	case pg_query.ObjectType_OBJECT_POLICY:
		return []domain.RLSEvent{{
			Kind:          domain.EventRenamePolicy,
			Schema:        rel.GetSchemaname(),
			Table:         rel.GetRelname(),
			PolicyName:    st.GetSubname(),
			NewPolicyName: st.GetNewname(),
			Span:          span,
		}}
	default:
		return nil
	}
}

func extractSetSchemaEvent(st *pg_query.AlterObjectSchemaStmt, span domain.SourceSpan) []domain.RLSEvent {
	if st.GetObjectType() != pg_query.ObjectType_OBJECT_TABLE {
		return nil
	}
	rel := st.GetRelation()
	if rel == nil || rel.GetRelname() == "" {
		return nil
	}
	return []domain.RLSEvent{{
		Kind:      domain.EventSetTableSchema,
		Schema:    rel.GetSchemaname(),
		Table:     rel.GetRelname(),
		NewSchema: st.GetNewschema(),
		Span:      span,
	}}
}

func extractAlterTableRLSEvents(st *pg_query.AlterTableStmt, span domain.SourceSpan) []domain.RLSEvent {
	rel := st.GetRelation()
	if rel == nil || rel.GetRelname() == "" {
		return nil
	}
	var out []domain.RLSEvent
	for _, cmdNode := range st.GetCmds() {
		cmd := cmdNode.GetAlterTableCmd()
		if cmd == nil {
			continue
		}
		var kind domain.RLSEventKind
		switch cmd.GetSubtype() {
		case pg_query.AlterTableType_AT_EnableRowSecurity:
			kind = domain.EventEnableRLS
		case pg_query.AlterTableType_AT_DisableRowSecurity:
			kind = domain.EventDisableRLS
		case pg_query.AlterTableType_AT_ForceRowSecurity:
			kind = domain.EventForceRLS
		case pg_query.AlterTableType_AT_NoForceRowSecurity:
			kind = domain.EventNoForceRLS
		default:
			continue
		}
		out = append(out, domain.RLSEvent{Kind: kind, Schema: rel.GetSchemaname(), Table: rel.GetRelname(), Span: span})
	}
	return out
}

func extractCreatePolicyEvent(st *pg_query.CreatePolicyStmt, span domain.SourceSpan) []domain.RLSEvent {
	rel := st.GetTable()
	if rel == nil || rel.GetRelname() == "" {
		return nil
	}
	return []domain.RLSEvent{{
		Kind:          domain.EventCreatePolicy,
		Schema:        rel.GetSchemaname(),
		Table:         rel.GetRelname(),
		PolicyName:    st.GetPolicyName(),
		Restrictive:   !st.GetPermissive(),
		Command:       mapPGPolicyCommand(st.GetCmdName()),
		Roles:         extractPGRoleSpecs(st.GetRoles()),
		UsingExpr:     renderRLSPGExpr(st.GetQual()),
		WithCheckExpr: renderRLSPGExpr(st.GetWithCheck()),
		Span:          span,
	}}
}

func extractAlterPolicyEvent(st *pg_query.AlterPolicyStmt, span domain.SourceSpan) []domain.RLSEvent {
	rel := st.GetTable()
	if rel == nil || rel.GetRelname() == "" {
		return nil
	}
	return []domain.RLSEvent{{
		Kind:           domain.EventAlterPolicy,
		Schema:         rel.GetSchemaname(),
		Table:          rel.GetRelname(),
		PolicyName:     st.GetPolicyName(),
		Roles:          extractPGRoleSpecs(st.GetRoles()),
		UsingExpr:      renderRLSPGExpr(st.GetQual()),
		WithCheckExpr:  renderRLSPGExpr(st.GetWithCheck()),
		HasRolesUpdate: len(st.GetRoles()) > 0,
		HasUsingUpdate: st.GetQual() != nil,
		HasCheckUpdate: st.GetWithCheck() != nil,
		Span:           span,
	}}
}
