package infrastructure

import (
	"regexp"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
	"github.com/nilgate/nilgate/internal/pgparse"
	pg_query "github.com/pganalyze/pg_query_go/v6"
)

var (
	staticDrizzleDupObjRe = regexp.MustCompile(`(?is)^\s*BEGIN\s+(.+?)\s+EXCEPTION\s+WHEN\s+duplicate_object\s+THEN\s+null\s*;\s*END\s*;?\s*$`)
	dynamicPLPGSQLTokenRe = regexp.MustCompile(`(?i)\b(execute|declare|loop|for|while|if|perform|raise|return|exception|begin)\b`)
)

// tryMapStaticDrizzleDoBlock chỉ gỡ vỏ duy nhất mẫu tĩnh chuẩn Drizzle Kit v0
// `DO $$ BEGIN <1 lệnh DDL tĩnh>; EXCEPTION WHEN duplicate_object THEN null; END $$;`.
// Mọi khối DO chứa EXECUTE, nhánh IF, vòng lặp hay lệnh động (TC-021 / dogfood-08) đều trả (nil, false) để giữ nguyên INCOMPLETE.
func tryMapStaticDrizzleDoBlock(file string, line int, st *pg_query.DoStmt) ([]domain.ClassifiedStatementInput, bool) {
	if st == nil {
		return nil, false
	}
	body, ok := extractDoStmtPLPGSQLBody(st)
	if !ok {
		return nil, false
	}
	innerSQL, ok := extractStaticDuplicateObjectDDL(body)
	if !ok {
		return nil, false
	}
	parsed, err := pgparse.ParseSQL(innerSQL)
	if err != nil || len(parsed.Statements) != 1 || parsed.Statements[0].Stmt == nil {
		return nil, false
	}
	innerNode := parsed.Statements[0].Stmt
	if !isAllowedStaticDoInnerNode(innerNode) {
		return nil, false
	}
	return mapModelNode(file, line, innerNode)
}

func extractDoStmtPLPGSQLBody(st *pg_query.DoStmt) (string, bool) {
	var body string
	for _, arg := range st.GetArgs() {
		de := arg.GetDefElem()
		if de == nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(de.GetDefname())) {
		case "as":
			if s := de.GetArg().GetString_(); s != nil {
				body = s.GetSval()
			}
		case "language":
			if s := de.GetArg().GetString_(); s != nil {
				if lang := strings.ToLower(strings.TrimSpace(s.GetSval())); lang != "" && lang != "plpgsql" {
					return "", false
				}
			}
		}
	}
	if strings.TrimSpace(body) == "" {
		return "", false
	}
	return body, true
}

func extractStaticDuplicateObjectDDL(body string) (string, bool) {
	m := staticDrizzleDupObjRe.FindStringSubmatch(body)
	if len(m) != 2 {
		return "", false
	}
	inner := strings.TrimSpace(m[1])
	if inner == "" || dynamicPLPGSQLTokenRe.MatchString(inner) {
		return "", false
	}
	return inner, true
}

func isAllowedStaticDoInnerNode(node *pg_query.Node) bool {
	switch node.Node.(type) {
	case *pg_query.Node_CreateEnumStmt,
		*pg_query.Node_AlterTableStmt,
		*pg_query.Node_CreateStmt,
		*pg_query.Node_IndexStmt:
		return true
	default:
		return false
	}
}
