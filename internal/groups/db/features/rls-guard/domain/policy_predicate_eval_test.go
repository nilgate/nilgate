package domain

import (
	"fmt"
	"strings"
	"testing"
)

func TestEvaluatePolicyPredicates_TC030CoreMatrix(t *testing.T) {
	sim := EvaluateFinalRLSState(FinalRLSInput{
		HasDiffScope:   true,
		ExposedSchemas: []string{"public"},
		ChangeEvents: []RLSEvent{
			// 1. PERMISSIVE FOR ALL TO anon USING (true) trên orders -> error
			{Kind: EventCreateTable, Table: "orders"},
			{Kind: EventEnableRLS, Table: "orders"},
			{Kind: EventCreatePolicy, Table: "orders", PolicyName: "orders_open_all", Command: CmdAll, Roles: []string{"anon"}, UsingExpr: "true", Span: SourceSpan{File: "pr.sql", StartLine: 10}},
			// 2. AS RESTRICTIVE USING (true) trên orders -> 0 lỗi
			{Kind: EventCreatePolicy, Table: "orders", PolicyName: "orders_restrictive", Restrictive: true, Command: CmdAll, Roles: []string{"anon"}, UsingExpr: "true", Span: SourceSpan{File: "pr.sql", StartLine: 12}},
			// 3. FOR SELECT TO anon USING (true) trên categories (thuộc publicReadTables) -> 0 lỗi
			{Kind: EventCreateTable, Table: "categories"},
			{Kind: EventEnableRLS, Table: "categories"},
			{Kind: EventCreatePolicy, Table: "categories", PolicyName: "cat_read", Command: CmdSelect, Roles: []string{"anon"}, UsingExpr: "true", Span: SourceSpan{File: "pr.sql", StartLine: 20}},
			// 4. FOR SELECT TO PUBLIC USING (1 = 1) ngoài publicReadTables -> info
			{Kind: EventCreateTable, Table: "posts"},
			{Kind: EventEnableRLS, Table: "posts"},
			{Kind: EventCreatePolicy, Table: "posts", PolicyName: "posts_read", Command: CmdSelect, Roles: []string{"PUBLIC"}, UsingExpr: "1 = 1", Span: SourceSpan{File: "pr.sql", StartLine: 30}},
		},
	})

	violations := EvaluatePolicyPredicates(PolicyPredicateInput{
		FinalTables:      sim.FinalTables,
		HasDiffScope:     true,
		ExposedSchemas:   []string{"public"},
		PublicReadTables: []string{"categories"},
	})
	if len(violations) != 2 {
		t.Fatalf("kỳ vọng đúng 2 vi phạm NG-DB-RLS-002 (orders=error, posts=info), nhận %+v", violations)
	}
	if violations[0].RuleID != RuleIDPermissiveAlwaysTrue || violations[0].Severity != SeverityError || violations[0].Table != "orders" || violations[0].PolicyName != "orders_open_all" {
		t.Fatalf("vi phạm 0 không khớp orders=error: %+v", violations[0])
	}
	if violations[1].RuleID != RuleIDPermissiveAlwaysTrue || violations[1].Severity != SeverityInfo || violations[1].Table != "posts" || violations[1].PolicyName != "posts_read" {
		t.Fatalf("vi phạm 1 không khớp posts=info: %+v", violations[1])
	}
}

func TestEvalPredicateConstant_FoldingAndDepthGuard(t *testing.T) {
	cases := []struct {
		expr string
		want PredicateConstantKind
	}{
		{"true", PredicateAlwaysTrue},
		{"((TRUE))", PredicateAlwaysTrue},
		{"'t'::bool", PredicateAlwaysTrue},
		{"'true'::boolean", PredicateAlwaysTrue},
		{"CAST('1' AS boolean)", PredicateAlwaysTrue},
		{"1 = 1", PredicateAlwaysTrue},
		{"'a' = 'a'", PredicateAlwaysTrue},
		{"1 <> 2", PredicateAlwaysTrue},
		{"1 != 2", PredicateAlwaysTrue},
		{"1 < 2", PredicateAlwaysTrue},
		{"2 > 1", PredicateAlwaysTrue},
		{"2 >= 2 AND 1 <= 2", PredicateAlwaysTrue},
		{"NOT false", PredicateAlwaysTrue},
		{"NOT (1 = 2)", PredicateAlwaysTrue},
		{"true OR auth.uid() = user_id", PredicateAlwaysTrue},
		{"auth.uid() = user_id OR (1 = 1)", PredicateAlwaysTrue},
		{"NULL IS NULL", PredicateAlwaysTrue},
		{"1 IS NOT NULL", PredicateAlwaysTrue},
		{"/* bypass */ true -- comment", PredicateAlwaysTrue},
		{"false", PredicateAlwaysFalse},
		{"'f'::bool", PredicateAlwaysFalse},
		{"1 = 2", PredicateAlwaysFalse},
		{"NOT true", PredicateAlwaysFalse},
		{"false AND auth.uid() = user_id", PredicateAlwaysFalse},
		{"NULL IS NOT NULL", PredicateAlwaysFalse},
		{"", PredicateNonConstant},
		{"NULL = NULL", PredicateNonConstant},
		{"auth.uid() = user_id", PredicateNonConstant},
		{"is_published = true", PredicateNonConstant},
		{"true AND auth.uid() = user_id", PredicateNonConstant},
		{"tenant_id = current_setting('app.tenant_id', true)::uuid", PredicateNonConstant},
		{strings.Repeat("(", 120) + "true" + strings.Repeat(")", 120), PredicateNonConstant},
	}

	for _, tc := range cases {
		got := EvalPredicateConstant(tc.expr)
		if got != tc.want {
			t.Errorf("EvalPredicateConstant(%q): kỳ vọng %s, nhận %s", tc.expr, tc.want, got)
		}
	}
}

func TestEvaluatePolicyPredicates_CommandsRolesSchemaAndZeroLeak(t *testing.T) {
	piiTrap := "PII_SECRET_TENANT_998811"
	sim := EvaluateFinalRLSState(FinalRLSInput{
		HasDiffScope:   true,
		ExposedSchemas: []string{"public"},
		BaselineEvents: []RLSEvent{
			// Bảng trong internal chuyển sang public trong PR phải được kiểm NG-DB-RLS-002
			{Kind: EventCreateTable, Schema: "internal", Table: "moved_tbl"},
			{Kind: EventEnableRLS, Schema: "internal", Table: "moved_tbl"},
			{Kind: EventCreatePolicy, Schema: "internal", Table: "moved_tbl", PolicyName: "p_moved", Command: CmdDelete, Roles: nil, UsingExpr: "true OR secret = '" + piiTrap + "'", Span: SourceSpan{File: "base.sql", StartLine: 4}},
		},
		ChangeEvents: []RLSEvent{
			{Kind: EventSetTableSchema, Schema: "internal", Table: "moved_tbl", NewSchema: "public", Span: SourceSpan{File: "pr.sql", StartLine: 2}},
			{Kind: EventCreateTable, Table: "events"},
			{Kind: EventEnableRLS, Table: "events"},
			// INSERT chỉ kiểm WITH CHECK (UsingExpr không ảnh hưởng)
			{Kind: EventCreatePolicy, Table: "events", PolicyName: "ins_safe", Command: CmdInsert, Roles: nil, UsingExpr: "true", WithCheckExpr: "auth.uid() = owner_id", Span: SourceSpan{File: "pr.sql", StartLine: 5}},
			{Kind: EventCreatePolicy, Table: "events", PolicyName: "ins_bad", Command: CmdInsert, Roles: nil, WithCheckExpr: "1 = 1 OR tag = '" + piiTrap + "'", Span: SourceSpan{File: "pr.sql", StartLine: 6}},
			// UPDATE kiểm cả USING lẫn WITH CHECK
			{Kind: EventCreatePolicy, Table: "events", PolicyName: "upd_bad", Command: CmdUpdate, Roles: []string{"anon"}, UsingExpr: "auth.uid() = owner_id", WithCheckExpr: "'t'::bool", Span: SourceSpan{File: "pr.sql", StartLine: 7}},
			// authenticated không kích hoạt NG-DB-RLS-002
			{Kind: EventCreatePolicy, Table: "events", PolicyName: "auth_ok", Command: CmdAll, Roles: []string{"authenticated", "service_role"}, UsingExpr: "true", Span: SourceSpan{File: "pr.sql", StartLine: 8}},
		},
	})

	violations := EvaluatePolicyPredicates(PolicyPredicateInput{
		FinalTables:    sim.FinalTables,
		HasDiffScope:   true,
		ExposedSchemas: []string{"public"},
	})
	if len(violations) != 3 {
		t.Fatalf("kỳ vọng 3 vi phạm (p_moved, ins_bad, upd_bad), nhận %+v", violations)
	}
	for _, v := range violations {
		if v.Severity != SeverityError {
			t.Fatalf("mọi vi phạm ghi/xóa đều phải là error, nhận %+v", v)
		}
		if strings.Contains(fmt.Sprintf("%+v", v), piiTrap) {
			t.Fatalf("vi phạm BR-012: rò biểu thức SQL gốc vào RLSViolation: %+v", v)
		}
	}
}

func TestEvalPredicateConstant_ExtendedEdgesAndScope(t *testing.T) {
	extra := []struct {
		expr string
		want PredicateConstantKind
	}{
		{"-1 < +2.5", PredicateAlwaysTrue},
		{"true = true AND false < true", PredicateAlwaysTrue},
		{"'a''b' = 'a''b'", PredicateAlwaysTrue},
		{"1::bool AND true::boolean", PredicateAlwaysTrue},
		{"0::bool OR CAST('no' AS pg_catalog.boolean)", PredicateAlwaysFalse},
		{"true IS TRUE AND false IS FALSE", PredicateAlwaysTrue},
		{"NULL IS NOT TRUE AND NULL IS NOT FALSE", PredicateAlwaysTrue},
		{"true OR col IN ('a', 'b')", PredicateAlwaysTrue},
		{"false AND (a + b = 3)", PredicateAlwaysFalse},
		{"true + 1", PredicateNonConstant},
		{"/* chua dong", PredicateNonConstant},
		{"'chuoi chua dong", PredicateNonConstant},
		{"CAST('1' AS text)", PredicateNonConstant},
		{"(1, 2) = (1, 2)", PredicateNonConstant},
	}
	for _, tc := range extra {
		if got := EvalPredicateConstant(tc.expr); got != tc.want {
			t.Errorf("EvalPredicateConstant(%q): kỳ vọng %s, nhận %s", tc.expr, tc.want, got)
		}
	}

	sim := EvaluateFinalRLSState(FinalRLSInput{
		BaselineEvents: []RLSEvent{
			{Kind: EventCreateTable, Schema: "internal", Table: "hidden"},
			{Kind: EventCreatePolicy, Schema: "internal", Table: "hidden", PolicyName: "p_int", Command: CmdAll, UsingExpr: "true"},
			{Kind: EventCreateTable, Schema: "public", Table: "catalog"},
			{Kind: EventCreatePolicy, Schema: "public", Table: "catalog", PolicyName: "p_cat", Command: CmdSelect, UsingExpr: "true"},
			{Kind: EventCreatePolicy, Schema: "public", Table: "catalog", PolicyName: "p_del_safe", Command: CmdDelete, UsingExpr: "owner_id = auth.uid()"},
			{Kind: EventCreatePolicy, Schema: "public", Table: "catalog", PolicyName: "p_upd_safe", Command: CmdUpdate, UsingExpr: "owner_id = auth.uid()"},
		},
	})
	got := EvaluatePolicyPredicates(PolicyPredicateInput{
		FinalTables:      sim.FinalTables,
		HasDiffScope:     false,
		ExposedSchemas:   []string{"public"},
		PublicReadTables: []string{"", `"public"."catalog"`},
	})
	if len(got) != 0 {
		t.Fatalf("kỳ vọng 0 vi phạm cho bảng internal, publicReadTables có schema và policy an toàn, nhận %+v", got)
	}
}
