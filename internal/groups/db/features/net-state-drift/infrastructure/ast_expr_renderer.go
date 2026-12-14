package infrastructure

import (
	"strconv"
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v6"
)

func renderPGTypeName(tn *pg_query.TypeName) string {
	if tn == nil {
		return ""
	}
	parts := extractStringList(tn.GetNames())
	if len(parts) >= 2 && (strings.EqualFold(parts[0], "pg_catalog") || strings.EqualFold(parts[0], "public")) {
		parts = parts[1:]
	}
	base := strings.Join(parts, ".")
	if mods := tn.GetTypmods(); len(mods) > 0 {
		modStrs := make([]string, 0, len(mods))
		for _, m := range mods {
			if s := renderPGExpr(m); s != "" {
				modStrs = append(modStrs, s)
			}
		}
		if len(modStrs) > 0 {
			base += "(" + strings.Join(modStrs, ",") + ")"
		}
	}
	if dims := len(tn.GetArrayBounds()); dims > 0 {
		base += strings.Repeat("[]", dims)
	}
	return base
}

func renderPGExpr(node *pg_query.Node) string {
	if node == nil {
		return ""
	}
	switch n := node.Node.(type) {
	case *pg_query.Node_AConst:
		return renderAConst(n.AConst)
	case *pg_query.Node_TypeCast:
		return renderPGExpr(n.TypeCast.GetArg()) + "::" + renderPGTypeName(n.TypeCast.GetTypeName())
	case *pg_query.Node_FuncCall:
		return renderFuncCall(n.FuncCall)
	case *pg_query.Node_ColumnRef:
		return renderColumnRef(n.ColumnRef)
	case *pg_query.Node_AExpr:
		return renderAExpr(n.AExpr)
	case *pg_query.Node_BoolExpr:
		return renderBoolExpr(n.BoolExpr)
	case *pg_query.Node_NullTest:
		if n.NullTest.GetNulltesttype() == pg_query.NullTestType_IS_NOT_NULL {
			return renderPGExpr(n.NullTest.GetArg()) + " IS NOT NULL"
		}
		return renderPGExpr(n.NullTest.GetArg()) + " IS NULL"
	case *pg_query.Node_SqlvalueFunction:
		return renderSQLValueFunction(n.SqlvalueFunction)
	case *pg_query.Node_CoalesceExpr:
		return "coalesce(" + renderNodeSlice(n.CoalesceExpr.GetArgs()) + ")"
	case *pg_query.Node_AArrayExpr:
		return "ARRAY[" + renderNodeSlice(n.AArrayExpr.GetElements()) + "]"
	case *pg_query.Node_List:
		return "(" + renderNodeSlice(n.List.GetItems()) + ")"
	default:
		return ""
	}
}

func renderAConst(c *pg_query.A_Const) string {
	if c == nil || c.GetIsnull() {
		return "NULL"
	}
	switch v := c.Val.(type) {
	case *pg_query.A_Const_Ival:
		return strconv.FormatInt(int64(v.Ival.GetIval()), 10)
	case *pg_query.A_Const_Fval:
		return v.Fval.GetFval()
	case *pg_query.A_Const_Boolval:
		return strconv.FormatBool(v.Boolval.GetBoolval())
	case *pg_query.A_Const_Sval:
		return "'" + strings.ReplaceAll(v.Sval.GetSval(), "'", "''") + "'"
	default:
		return ""
	}
}

func renderFuncCall(fc *pg_query.FuncCall) string {
	parts := extractStringList(fc.GetFuncname())
	if len(parts) >= 2 && strings.EqualFold(parts[0], "pg_catalog") {
		parts = parts[1:]
	}
	return strings.Join(parts, ".") + "(" + renderNodeSlice(fc.GetArgs()) + ")"
}

func renderColumnRef(cr *pg_query.ColumnRef) string {
	parts := make([]string, 0, len(cr.GetFields()))
	for _, f := range cr.GetFields() {
		if s := f.GetString_(); s != nil {
			parts = append(parts, formatPGIdentPart(s.GetSval()))
		} else if f.GetAStar() != nil {
			parts = append(parts, "*")
		}
	}
	return strings.Join(parts, ".")
}

func formatPGIdentPart(raw string) string {
	if isSimpleLowerIdentPart(raw) {
		return raw
	}
	return `"` + strings.ReplaceAll(raw, `"`, `""`) + `"`
}

func isSimpleLowerIdentPart(id string) bool {
	if len(id) == 0 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLower && c != '_' {
			return false
		}
		if !isLower && !isDigit && c != '_' {
			return false
		}
	}
	return true
}

func renderAExpr(e *pg_query.A_Expr) string {
	op := strings.Join(extractStringList(e.GetName()), ".")
	if e.GetKind() == pg_query.A_Expr_Kind_AEXPR_IN {
		keyword := "IN"
		if op == "<>" {
			keyword = "NOT IN"
		}
		return renderPGExpr(e.GetLexpr()) + " " + keyword + " " + renderPGExpr(e.GetRexpr())
	}
	if e.GetLexpr() == nil {
		return op + renderPGExpr(e.GetRexpr())
	}
	return renderPGExpr(e.GetLexpr()) + " " + op + " " + renderPGExpr(e.GetRexpr())
}

func renderBoolExpr(be *pg_query.BoolExpr) string {
	args := be.GetArgs()
	if be.GetBoolop() == pg_query.BoolExprType_NOT_EXPR && len(args) > 0 {
		return "NOT (" + renderPGExpr(args[0]) + ")"
	}
	sep := " AND "
	if be.GetBoolop() == pg_query.BoolExprType_OR_EXPR {
		sep = " OR "
	}
	parts := make([]string, 0, len(args))
	for _, a := range args {
		parts = append(parts, renderPGExpr(a))
	}
	return "(" + strings.Join(parts, sep) + ")"
}

func renderSQLValueFunction(svf *pg_query.SQLValueFunction) string {
	switch svf.GetOp() {
	case pg_query.SQLValueFunctionOp_SVFOP_CURRENT_TIMESTAMP, pg_query.SQLValueFunctionOp_SVFOP_CURRENT_TIMESTAMP_N:
		return "CURRENT_TIMESTAMP"
	case pg_query.SQLValueFunctionOp_SVFOP_CURRENT_DATE:
		return "CURRENT_DATE"
	case pg_query.SQLValueFunctionOp_SVFOP_CURRENT_TIME, pg_query.SQLValueFunctionOp_SVFOP_CURRENT_TIME_N:
		return "CURRENT_TIME"
	case pg_query.SQLValueFunctionOp_SVFOP_LOCALTIME, pg_query.SQLValueFunctionOp_SVFOP_LOCALTIME_N:
		return "LOCALTIME"
	case pg_query.SQLValueFunctionOp_SVFOP_LOCALTIMESTAMP, pg_query.SQLValueFunctionOp_SVFOP_LOCALTIMESTAMP_N:
		return "LOCALTIMESTAMP"
	case pg_query.SQLValueFunctionOp_SVFOP_CURRENT_USER, pg_query.SQLValueFunctionOp_SVFOP_USER:
		return "CURRENT_USER"
	case pg_query.SQLValueFunctionOp_SVFOP_CURRENT_SCHEMA:
		return "CURRENT_SCHEMA"
	default:
		return ""
	}
}

func renderNodeSlice(nodes []*pg_query.Node) string {
	parts := make([]string, 0, len(nodes))
	for _, n := range nodes {
		parts = append(parts, renderPGExpr(n))
	}
	return strings.Join(parts, ", ")
}

func extractStringList(nodes []*pg_query.Node) []string {
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if s := n.GetString_(); s != nil {
			out = append(out, s.GetSval())
		}
	}
	return out
}

func extractQualifiedName(nodes []*pg_query.Node) (string, string) {
	parts := extractStringList(nodes)
	switch len(parts) {
	case 0:
		return "", ""
	case 1:
		return "", parts[0]
	default:
		return parts[len(parts)-2], parts[len(parts)-1]
	}
}

func mapFKActionCode(code string) string {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "c":
		return "CASCADE"
	case "r":
		return "RESTRICT"
	case "n":
		return "SET NULL"
	case "d":
		return "SET DEFAULT"
	default:
		return "NO ACTION"
	}
}
