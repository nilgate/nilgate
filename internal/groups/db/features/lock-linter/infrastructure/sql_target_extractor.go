package infrastructure

import (
	"strings"

	"github.com/nilgate/nilgate/internal/pgparse"
	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// SQLStmtTarget mô tả đối tượng bảng/thao tác tại một dải dòng SQL trích bằng pgparse WASM.
type SQLStmtTarget struct {
	StartLine int
	EndLine   int
	Schema    string
	Table     string
	Operation string
}

// ExtractSQLTargets trích danh sách dải dòng -> (Schema, Table, Operation) từ nội dung SQL bằng pgparse WASM.
func ExtractSQLTargets(sqlText string) []SQLStmtTarget {
	parsed, err := pgparse.ParseSQL(sqlText)
	if err != nil || parsed == nil {
		return nil
	}
	out := make([]SQLStmtTarget, 0, len(parsed.Statements))
	for _, ps := range parsed.Statements {
		schema, table, op := extractNodeTarget(ps.Stmt)
		if table == "" && op == "" {
			continue
		}
		startLine := max(ps.Line, 1)
		endLine := lineAtOffset(sqlText, ps.EndOffset)
		if endLine < startLine {
			endLine = startLine
		}
		out = append(out, SQLStmtTarget{
			StartLine: startLine,
			EndLine:   endLine,
			Schema:    schema,
			Table:     table,
			Operation: op,
		})
	}
	return out
}

// MatchTargetForLine tìm đối tượng bảng ứng với dòng StartLine 1-based.
func MatchTargetForLine(targets []SQLStmtTarget, line int) (schema, table, operation string) {
	for _, t := range targets {
		if line >= t.StartLine && line <= t.EndLine {
			return t.Schema, t.Table, t.Operation
		}
	}
	return "", "", ""
}

func extractNodeTarget(node *pg_query.Node) (string, string, string) {
	if node == nil {
		return "", "", ""
	}
	switch n := node.Node.(type) {
	case *pg_query.Node_IndexStmt:
		rel := n.IndexStmt.GetRelation()
		return normTargetSchema(rel.GetSchemaname()), rel.GetRelname(), "create_index"
	case *pg_query.Node_AlterTableStmt:
		rel := n.AlterTableStmt.GetRelation()
		return normTargetSchema(rel.GetSchemaname()), rel.GetRelname(), "alter_table"
	case *pg_query.Node_CreateStmt:
		rel := n.CreateStmt.GetRelation()
		return normTargetSchema(rel.GetSchemaname()), rel.GetRelname(), "create_table"
	case *pg_query.Node_DropStmt:
		return extractDropTarget(n.DropStmt)
	case *pg_query.Node_ReindexStmt:
		if rel := n.ReindexStmt.GetRelation(); rel != nil {
			return normTargetSchema(rel.GetSchemaname()), rel.GetRelname(), "reindex"
		}
		return "public", n.ReindexStmt.GetName(), "reindex"
	case *pg_query.Node_TruncateStmt:
		for _, r := range n.TruncateStmt.GetRelations() {
			if rv := r.GetRangeVar(); rv != nil {
				return normTargetSchema(rv.GetSchemaname()), rv.GetRelname(), "truncate"
			}
		}
	}
	return "", "", ""
}

func extractDropTarget(ds *pg_query.DropStmt) (string, string, string) {
	op := "drop_table"
	if ds.GetRemoveType() == pg_query.ObjectType_OBJECT_INDEX {
		op = "drop_index"
	} else if ds.GetRemoveType() != pg_query.ObjectType_OBJECT_TABLE {
		return "", "", ""
	}
	for _, obj := range ds.GetObjects() {
		if list := obj.GetList(); list != nil {
			var parts []string
			for _, it := range list.GetItems() {
				if s := it.GetString_(); s != nil && s.GetSval() != "" {
					parts = append(parts, s.GetSval())
				}
			}
			switch len(parts) {
			case 1:
				return "public", parts[0], op
			default:
				if len(parts) >= 2 {
					return normTargetSchema(parts[len(parts)-2]), parts[len(parts)-1], op
				}
			}
		}
	}
	return "", "", ""
}

func normTargetSchema(s string) string {
	if t := strings.ToLower(strings.TrimSpace(s)); t != "" {
		return t
	}
	return "public"
}

func lineAtOffset(text string, off int) int {
	if off <= 0 {
		return 1
	}
	if off > len(text) {
		off = len(text)
	}
	return 1 + strings.Count(text[:off], "\n")
}
