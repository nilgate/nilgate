package infrastructure

import (
	"strconv"
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v6"

	"github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/domain"
)

const opaqueExprPlaceholder = "__opaque_expr__"

func renderRLSPGExpr(node *pg_query.Node) string {
	if node == nil {
		return ""
	}
	switch n := node.Node.(type) {
	case *pg_query.Node_AConst:
		return renderRLSAConst(n.AConst)
	case *pg_query.Node_TypeCast:
		return "(" + renderRLSPGExpr(n.TypeCast.GetArg()) + ")::" + renderRLSTypeName(n.TypeCast.GetTypeName())
	case *pg_query.Node_FuncCall:
		return renderRLSFuncCall(n.FuncCall)
	case *pg_query.Node_ColumnRef:
		return renderRLSColumnRef(n.ColumnRef)
	case *pg_query.Node_AExpr:
		return renderRLSAExpr(n.AExpr)
	case *pg_query.Node_BoolExpr:
		return renderRLSBoolExpr(n.BoolExpr)
	case *pg_query.Node_NullTest:
		if n.NullTest.GetNulltesttype() == pg_query.NullTestType_IS_NOT_NULL {
			return "(" + renderRLSPGExpr(n.NullTest.GetArg()) + " IS NOT NULL)"
		}
		return "(" + renderRLSPGExpr(n.NullTest.GetArg()) + " IS NULL)"
	case *pg_query.Node_BooleanTest:
		return renderRLSBooleanTest(n.BooleanTest)
	case *pg_query.Node_SqlvalueFunction:
		return renderRLSSQLValueFunc(n.SqlvalueFunction)
	case *pg_query.Node_CoalesceExpr:
		return "coalesce(" + renderRLSNodeSlice(n.CoalesceExpr.GetArgs()) + ")"
	case *pg_query.Node_List:
		return "(" + renderRLSNodeSlice(n.List.GetItems()) + ")"
	default:
		return opaqueExprPlaceholder
	}
}

func renderRLSAConst(c *pg_query.A_Const) string {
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
		return opaqueExprPlaceholder
	}
}

func renderRLSTypeName(tn *pg_query.TypeName) string {
	if tn == nil {
		return ""
	}
	parts := extractPGStringList(tn.GetNames())
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ".")
}

func renderRLSFuncCall(fc *pg_query.FuncCall) string {
	parts := extractPGStringList(fc.GetFuncname())
	if len(parts) == 0 {
		return opaqueExprPlaceholder
	}
	return strings.Join(parts, ".") + "(" + renderRLSNodeSlice(fc.GetArgs()) + ")"
}

func renderRLSColumnRef(cr *pg_query.ColumnRef) string {
	parts := make([]string, 0, len(cr.GetFields()))
	for _, f := range cr.GetFields() {
		if s := f.GetString_(); s != nil {
			parts = append(parts, s.GetSval())
		} else if f.GetAStar() != nil {
			parts = append(parts, "*")
		}
	}
	if len(parts) == 0 {
		return opaqueExprPlaceholder
	}
	return strings.Join(parts, ".")
}

func renderRLSAExpr(e *pg_query.A_Expr) string {
	op := strings.Join(extractPGStringList(e.GetName()), ".")
	if e.GetKind() == pg_query.A_Expr_Kind_AEXPR_IN {
		kw := "IN"
		if op == "<>" {
			kw = "NOT IN"
		}
		return "(" + renderRLSPGExpr(e.GetLexpr()) + " " + kw + " " + renderRLSPGExpr(e.GetRexpr()) + ")"
	}
	if e.GetLexpr() == nil {
		return "(" + op + renderRLSPGExpr(e.GetRexpr()) + ")"
	}
	return "(" + renderRLSPGExpr(e.GetLexpr()) + " " + op + " " + renderRLSPGExpr(e.GetRexpr()) + ")"
}

func renderRLSBoolExpr(be *pg_query.BoolExpr) string {
	args := be.GetArgs()
	if be.GetBoolop() == pg_query.BoolExprType_NOT_EXPR && len(args) > 0 {
		return "(NOT (" + renderRLSPGExpr(args[0]) + "))"
	}
	sep := " AND "
	if be.GetBoolop() == pg_query.BoolExprType_OR_EXPR {
		sep = " OR "
	}
	parts := make([]string, 0, len(args))
	for _, a := range args {
		parts = append(parts, renderRLSPGExpr(a))
	}
	return "(" + strings.Join(parts, sep) + ")"
}

func renderRLSBooleanTest(bt *pg_query.BooleanTest) string {
	arg := renderRLSPGExpr(bt.GetArg())
	switch bt.GetBooltesttype() {
	case pg_query.BoolTestType_IS_TRUE:
		return "(" + arg + " IS TRUE)"
	case pg_query.BoolTestType_IS_NOT_TRUE:
		return "(" + arg + " IS NOT TRUE)"
	case pg_query.BoolTestType_IS_FALSE:
		return "(" + arg + " IS FALSE)"
	case pg_query.BoolTestType_IS_NOT_FALSE:
		return "(" + arg + " IS NOT FALSE)"
	default:
		return opaqueExprPlaceholder
	}
}

func renderRLSSQLValueFunc(svf *pg_query.SQLValueFunction) string {
	switch svf.GetOp() {
	case pg_query.SQLValueFunctionOp_SVFOP_CURRENT_USER, pg_query.SQLValueFunctionOp_SVFOP_USER:
		return "CURRENT_USER"
	case pg_query.SQLValueFunctionOp_SVFOP_CURRENT_SCHEMA:
		return "CURRENT_SCHEMA"
	default:
		return opaqueExprPlaceholder
	}
}

func renderRLSNodeSlice(nodes []*pg_query.Node) string {
	parts := make([]string, 0, len(nodes))
	for _, n := range nodes {
		parts = append(parts, renderRLSPGExpr(n))
	}
	return strings.Join(parts, ", ")
}

func extractPGStringList(nodes []*pg_query.Node) []string {
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if s := n.GetString_(); s != nil {
			out = append(out, s.GetSval())
		}
	}
	return out
}

func extractPGRoleSpecs(nodes []*pg_query.Node) []string {
	if len(nodes) == 0 {
		return nil
	}
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		rs := n.GetRoleSpec()
		if rs == nil {
			continue
		}
		switch rs.GetRoletype() {
		case pg_query.RoleSpecType_ROLESPEC_PUBLIC:
			out = append(out, "public")
		case pg_query.RoleSpecType_ROLESPEC_CSTRING:
			if name := strings.TrimSpace(rs.GetRolename()); name != "" {
				out = append(out, name)
			}
		case pg_query.RoleSpecType_ROLESPEC_CURRENT_USER:
			out = append(out, "current_user")
		case pg_query.RoleSpecType_ROLESPEC_CURRENT_ROLE:
			out = append(out, "current_role")
		case pg_query.RoleSpecType_ROLESPEC_SESSION_USER:
			out = append(out, "session_user")
		}
	}
	return out
}

func mapPGPolicyCommand(cmdName string) domain.PolicyCommand {
	switch strings.ToUpper(strings.TrimSpace(cmdName)) {
	case "SELECT":
		return domain.CmdSelect
	case "INSERT":
		return domain.CmdInsert
	case "UPDATE":
		return domain.CmdUpdate
	case "DELETE":
		return domain.CmdDelete
	default:
		return domain.CmdAll
	}
}

func splitQualifiedTable(parts []string) (string, string) {
	switch len(parts) {
	case 0:
		return "", ""
	case 1:
		return "", parts[0]
	default:
		return parts[len(parts)-2], parts[len(parts)-1]
	}
}
