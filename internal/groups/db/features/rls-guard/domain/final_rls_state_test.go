package domain

import (
	"slices"
	"testing"
)

func TestEvaluateFinalRLSState_TC029HappyAndReplacePolicy(t *testing.T) {
	res := EvaluateFinalRLSState(FinalRLSInput{
		HasDiffScope:   true,
		ExposedSchemas: []string{"public"},
		BaselineEvents: []RLSEvent{
			{Kind: EventCreateTable, Schema: "public", Table: "profiles", Span: SourceSpan{File: "0000_base.sql", StartLine: 1}},
			{Kind: EventEnableRLS, Schema: "public", Table: "profiles", Span: SourceSpan{File: "0000_base.sql", StartLine: 2}},
			{Kind: EventCreatePolicy, Schema: "public", Table: "profiles", PolicyName: "profiles_old", Command: CmdSelect, Span: SourceSpan{File: "0000_base.sql", StartLine: 3}},
		},
		ChangeEvents: []RLSEvent{
			{Kind: EventCreateTable, Schema: "public", Table: "invoices", Span: SourceSpan{File: "0001_pr.sql", StartLine: 5}},
			{Kind: EventDropPolicy, Schema: "public", Table: "profiles", PolicyName: "profiles_old", Span: SourceSpan{File: "0001_pr.sql", StartLine: 9}},
			{Kind: EventCreatePolicy, Schema: "public", Table: "profiles", PolicyName: "profiles_new", Command: CmdSelect, Span: SourceSpan{File: "0001_pr.sql", StartLine: 10}},
		},
	})

	if len(res.Violations) != 1 {
		t.Fatalf("kỳ vọng đúng 1 vi phạm (invoices thiếu RLS, profiles không báo giả), nhận %+v", res.Violations)
	}
	v := res.Violations[0]
	if v.RuleID != RuleIDTableMissingRLS || v.Severity != SeverityError || v.Table != "invoices" || v.Span.StartLine != 5 {
		t.Fatalf("vi phạm NG-DB-RLS-001 không khớp kỳ vọng: %+v", v)
	}
	if _, ok := res.FinalTables["public.profiles"].Policies["profiles_new"]; !ok {
		t.Fatalf("FinalTables thiếu policy thay thế profiles_new: %+v", res.FinalTables["public.profiles"])
	}
}

func TestEvaluateFinalRLSState_DroppedPoliciesCoverage(t *testing.T) {
	t.Run("xoa sach policy FOR ALL chi tao lai FOR SELECT bao NG-DB-RLS-003 thieu 3 thao tac", func(t *testing.T) {
		res := EvaluateFinalRLSState(FinalRLSInput{
			HasDiffScope: true,
			BaselineEvents: []RLSEvent{
				{Kind: EventCreateTable, Table: "orders", Span: SourceSpan{File: "base.sql", StartLine: 1}},
				{Kind: EventEnableRLS, Table: "orders", Span: SourceSpan{File: "base.sql", StartLine: 2}},
				{Kind: EventCreatePolicy, Table: "orders", PolicyName: "orders_all", Command: CmdAll, Span: SourceSpan{File: "base.sql", StartLine: 3}},
			},
			ChangeEvents: []RLSEvent{
				{Kind: EventDropPolicy, Table: "orders", PolicyName: "orders_all", Span: SourceSpan{File: "pr.sql", StartLine: 14}},
				{Kind: EventCreatePolicy, Table: "orders", PolicyName: "orders_sel", Command: CmdSelect, Span: SourceSpan{File: "pr.sql", StartLine: 16}},
			},
		})
		if len(res.Violations) != 1 {
			t.Fatalf("kỳ vọng 1 cảnh báo NG-DB-RLS-003, nhận %+v", res.Violations)
		}
		v := res.Violations[0]
		wantLost := []PolicyCommand{CmdInsert, CmdUpdate, CmdDelete}
		if v.RuleID != RuleIDAllPoliciesDropped || v.Severity != SeverityWarning || v.Span.StartLine != 14 || !slices.Equal(v.LostCommands, wantLost) {
			t.Fatalf("chi tiết NG-DB-RLS-003 không khớp: %+v", v)
		}
	})

	t.Run("xoa policy AS RESTRICTIVE khong bao gia NG-DB-RLS-003", func(t *testing.T) {
		res := EvaluateFinalRLSState(FinalRLSInput{
			HasDiffScope: true,
			BaselineEvents: []RLSEvent{
				{Kind: EventCreateTable, Table: "docs", Span: SourceSpan{File: "base.sql", StartLine: 1}},
				{Kind: EventEnableRLS, Table: "docs", Span: SourceSpan{File: "base.sql", StartLine: 2}},
				{Kind: EventCreatePolicy, Table: "docs", PolicyName: "p_perm", Command: CmdSelect},
				{Kind: EventCreatePolicy, Table: "docs", PolicyName: "p_rest", Restrictive: true, Command: CmdDelete},
			},
			ChangeEvents: []RLSEvent{
				{Kind: EventDropPolicy, Table: "docs", PolicyName: "p_rest", Span: SourceSpan{File: "pr.sql", StartLine: 4}},
			},
		})
		if len(res.Violations) != 0 {
			t.Fatalf("xóa policy RESTRICTIVE không được phát NG-DB-RLS-003, nhận %+v", res.Violations)
		}
	})
}

func TestEvaluateFinalRLSState_TableLifecycleAndDisableRLS(t *testing.T) {
	res := EvaluateFinalRLSState(FinalRLSInput{
		HasDiffScope: true,
		BaselineEvents: []RLSEvent{
			{Kind: EventCreateTable, Table: "legacy_on", Span: SourceSpan{File: "base.sql", StartLine: 1}},
			{Kind: EventEnableRLS, Table: "legacy_on", Span: SourceSpan{File: "base.sql", StartLine: 2}},
			{Kind: EventCreatePolicy, Table: "legacy_on", PolicyName: "p1", Command: CmdAll},
		},
		ChangeEvents: []RLSEvent{
			// Tạo rồi bật RLS cùng PR -> 0 lỗi
			{Kind: EventCreateTable, Table: "safe_tbl", Span: SourceSpan{File: "pr.sql", StartLine: 1}},
			{Kind: EventEnableRLS, Table: "safe_tbl", Span: SourceSpan{File: "pr.sql", StartLine: 2}},
			{Kind: EventForceRLS, Table: "safe_tbl", Span: SourceSpan{File: "pr.sql", StartLine: 3}},
			// Tạo rồi DROP TABLE cùng PR -> 0 lỗi
			{Kind: EventCreateTable, Table: "temp_tbl", Span: SourceSpan{File: "pr.sql", StartLine: 5}},
			{Kind: EventDropTable, Table: "temp_tbl", Span: SourceSpan{File: "pr.sql", StartLine: 8}},
			// Phân vùng con PARTITION OF -> bỏ qua NG-DB-RLS-001
			{Kind: EventCreateTable, Table: "events_2026", IsPartitionChild: true, Span: SourceSpan{File: "pr.sql", StartLine: 10}},
			// Tắt RLS kèm DROP POLICY trên bảng cũ -> chỉ báo NG-DB-RLS-001, không trùng NG-DB-RLS-003
			{Kind: EventDropPolicy, Table: "legacy_on", PolicyName: "p1", Span: SourceSpan{File: "pr.sql", StartLine: 19}},
			{Kind: EventDisableRLS, Table: "legacy_on", Span: SourceSpan{File: "pr.sql", StartLine: 20}},
		},
	})

	if len(res.Violations) != 1 {
		t.Fatalf("kỳ vọng đúng 1 lỗi NG-DB-RLS-001 cho legacy_on, nhận %+v", res.Violations)
	}
	v := res.Violations[0]
	if v.RuleID != RuleIDTableMissingRLS || v.Table != "legacy_on" || v.Span.StartLine != 20 {
		t.Fatalf("kỳ vọng NG-DB-RLS-001 tại dòng 20 của legacy_on, nhận %+v", v)
	}
	if _, exists := res.FinalTables["public.temp_tbl"]; exists {
		t.Fatal("bảng đã DROP TABLE không được còn trong FinalTables")
	}
	if !res.FinalTables["public.safe_tbl"].RLSForced {
		t.Fatal("trạng thái RLSForced của safe_tbl phải được ghi nhận là true")
	}
}

func TestEvaluateFinalRLSState_ExposedSchemasAndSetSchema(t *testing.T) {
	res := EvaluateFinalRLSState(FinalRLSInput{
		HasDiffScope:   true,
		ExposedSchemas: []string{`"Public"`, "api"},
		BaselineEvents: []RLSEvent{
			{Kind: EventCreateTable, Schema: "internal", Table: "secret_jobs", Span: SourceSpan{File: "base.sql", StartLine: 1}},
			{Kind: EventCreateTable, Schema: "internal", Table: "promoted_tbl", Span: SourceSpan{File: "base.sql", StartLine: 5}},
		},
		ChangeEvents: []RLSEvent{
			{Kind: EventCreateTable, Schema: "internal", Table: "worker_queue", Span: SourceSpan{File: "pr.sql", StartLine: 2}},
			{Kind: EventSetTableSchema, Schema: "internal", Table: "promoted_tbl", NewSchema: "api", Span: SourceSpan{File: "pr.sql", StartLine: 9}},
		},
	})

	if len(res.Violations) != 1 {
		t.Fatalf("chỉ bảng chuyển sang schema api thuộc exposedSchemas mới bị báo, nhận %+v", res.Violations)
	}
	v := res.Violations[0]
	if v.RuleID != RuleIDTableMissingRLS || v.Schema != "api" || v.Table != "promoted_tbl" || v.Span.StartLine != 9 {
		t.Fatalf("vi phạm SET SCHEMA không khớp: %+v", v)
	}
}

func TestEvaluateFinalRLSState_DiffScopeRenameAndAlterPolicy(t *testing.T) {
	baseline := []RLSEvent{
		{Kind: EventCreateTable, Table: "old_debt", Span: SourceSpan{File: "base.sql", StartLine: 1}},
		{Kind: EventCreateTable, Table: "accounts", Span: SourceSpan{File: "base.sql", StartLine: 4}},
		{Kind: EventEnableRLS, Table: "accounts", Span: SourceSpan{File: "base.sql", StartLine: 5}},
		{Kind: EventCreatePolicy, Table: "accounts", PolicyName: "acc_sel", Command: CmdSelect, Roles: []string{"authenticated"}, UsingExpr: "auth.uid() = id"},
	}
	changes := []RLSEvent{
		{Kind: EventRenamePolicy, Table: "accounts", PolicyName: "acc_sel", NewPolicyName: "acc_read", Span: SourceSpan{File: "pr.sql", StartLine: 2}},
		{Kind: EventAlterPolicy, Table: "accounts", PolicyName: "acc_read", HasUsingUpdate: true, UsingExpr: "true", Span: SourceSpan{File: "pr.sql", StartLine: 3}},
		{Kind: EventRenameTable, Table: "accounts", NewTable: "user_accounts", Span: SourceSpan{File: "pr.sql", StartLine: 4}},
	}

	diffRes := EvaluateFinalRLSState(FinalRLSInput{HasDiffScope: true, BaselineEvents: baseline, ChangeEvents: changes})
	if len(diffRes.Violations) != 0 {
		t.Fatalf("HasDiffScope=true không được báo nợ cũ old_debt hay RenamePolicy/RenameTable hợp lệ, nhận %+v", diffRes.Violations)
	}
	pol, ok := diffRes.FinalTables["public.user_accounts"].Policies["acc_read"]
	if !ok || pol.UsingExpr != "true" || !pol.TouchedInChange {
		t.Fatalf("RenameTable/RenamePolicy/AlterPolicy chưa bảo toàn trạng thái chính sách: %+v", diffRes.FinalTables["public.user_accounts"])
	}

	fullRes := EvaluateFinalRLSState(FinalRLSInput{HasDiffScope: false, BaselineEvents: baseline, ChangeEvents: changes})
	if len(fullRes.Violations) != 1 || fullRes.Violations[0].Table != "old_debt" {
		t.Fatalf("HasDiffScope=false phải bắt cả bảng nợ cũ old_debt, nhận %+v", fullRes.Violations)
	}
}

func TestEvaluateFinalRLSState_CommandsNoForceAndDeterministicSort(t *testing.T) {
	res := EvaluateFinalRLSState(FinalRLSInput{
		HasDiffScope:   false,
		ExposedSchemas: []string{"public", "app"},
		ChangeEvents: []RLSEvent{
			// Sự kiện rỗng tên bảng/policy và thao tác trên policy không tồn tại phải an toàn (no-op)
			{Kind: EventCreateTable, Table: ""},
			{Kind: EventCreatePolicy, Table: "orders", PolicyName: ""},
			{Kind: EventAlterPolicy, Table: "orders", PolicyName: "ghost"},
			{Kind: EventDropPolicy, Table: "orders", PolicyName: "ghost"},
			{Kind: EventRenamePolicy, Table: "orders", PolicyName: "ghost", NewPolicyName: "x"},
			// Bảng đủ 4 lệnh INSERT/UPDATE/DELETE + NO FORCE + AlterPolicy Roles/WithCheck
			{Kind: EventEnableRLS, Table: "orders", Span: SourceSpan{File: "b.sql", StartLine: 1}},
			{Kind: EventForceRLS, Table: "orders"},
			{Kind: EventNoForceRLS, Table: "orders"},
			{Kind: EventCreatePolicy, Table: "orders", PolicyName: "p_ins", Command: CmdInsert, Roles: []string{"public"}},
			{Kind: EventCreatePolicy, Table: "orders", PolicyName: "p_upd", Command: CmdUpdate, WithCheckExpr: "true"},
			{Kind: EventAlterPolicy, Table: "orders", PolicyName: "p_ins", HasRolesUpdate: true, Roles: []string{"authenticated"}, HasCheckUpdate: true, WithCheckExpr: "org_id = 1"},
			{Kind: EventDropPolicy, Table: "orders", PolicyName: "p_upd", Span: SourceSpan{File: "b.sql", StartLine: 12}},
			// RenameTable trên bảng chưa tồn tại trong baseline và chưa bật RLS + sắp xếp nhiều tệp/dòng/schema
			{Kind: EventRenameTable, Schema: "app", Table: "z_tbl", NewTable: "z_renamed", Span: SourceSpan{File: "a.sql", StartLine: 5}},
			{Kind: EventCreateTable, Schema: "public", Table: "a_tbl", Span: SourceSpan{File: "a.sql", StartLine: 5}},
			{Kind: EventCreateTable, Schema: "public", Table: "b_tbl", Span: SourceSpan{File: "a.sql", StartLine: 2}},
		},
	})

	if res.FinalTables["public.orders"].RLSForced {
		t.Fatal("NO FORCE ROW LEVEL SECURITY phải đặt RLSForced=false")
	}
	if len(res.Violations) != 4 {
		t.Fatalf("kỳ vọng 4 vi phạm đã sắp xếp tất định, nhận %+v", res.Violations)
	}
	wantOrder := []string{"public.b_tbl", "app.z_renamed", "public.a_tbl", "public.orders"}
	for i, want := range wantOrder {
		got := res.Violations[i].Schema + "." + res.Violations[i].Table
		if got != want {
			t.Fatalf("thứ tự vi phạm tại vị trí %d: kỳ vọng %s, nhận %s (%+v)", i, want, got, res.Violations)
		}
	}
}
