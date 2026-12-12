package domain

import (
	"slices"
	"strings"
	"testing"
)

func TestStmtClassifier_TC020OutOfModelAndNeutralStmts(t *testing.T) {
	t.Run("TC-020: Lớp M + lệnh phiên trung tính (0 gap) + Lớp O sinh đủ CoverageGap outOfModel", func(t *testing.T) {
		initial := NewSchemaModel()
		inputs := []ClassifiedStatementInput{
			{File: "drizzle/0001.sql", Line: 1, RawTag: "TransactionStmt"},
			{File: "drizzle/0001.sql", Line: 2, RawTag: "VariableSetStmt"},
			{File: "drizzle/0001.sql", Line: 3, Stmt: CreateTableStmt{
				Line: 3, Name: "users", Columns: []ColumnSpec{{Name: "id", RawType: "bigint", PrimaryKey: true}},
			}},
			{File: "drizzle/0001.sql", Line: 6, RawTag: "AlterTableValidateConstraintStmt"},
			{File: "drizzle/0001.sql", Line: 7, RawTag: "CreateTrigStmt"},
			{File: "drizzle/0001.sql", Line: 10, RawTag: "CreateFunctionStmt"},
			{File: "drizzle/0001.sql", Line: 15, RawTag: "UpdateStmt"},
			{File: "drizzle/0001.sql", Line: 18, RawTag: "CommentStmt"},
			{File: "drizzle/0001.sql", Line: 20, RawTag: "CreateExtensionStmt"},
			{File: "drizzle/0001.sql", Line: 22, RawTag: "TransactionStmt"},
		}
		res, err := EvaluateClassifiedStatements(initial, inputs)
		if err != nil {
			t.Fatalf("EvaluateClassifiedStatements thất bại: %v", err)
		}
		if res.Incomplete || len(res.DynamicIssues) != 0 || res.FinalState == nil || res.FinalState.Tables["public.users"] == nil {
			t.Fatalf("TC-020 phải hoàn tất sạch và dựng bảng users: %+v", res)
		}
		if len(initial.Tables) != 0 {
			t.Fatalf("initial bị mutate trái quy tắc bất biến")
		}
		gotConstructs := make([]string, len(res.CoverageGaps))
		for i, g := range res.CoverageGaps {
			if g.Category != CoverageGapCategoryOutOfModel || g.File != "drizzle/0001.sql" {
				t.Fatalf("CoverageGap sai category/file: %+v", g)
			}
			gotConstructs[i] = g.Construct
		}
		want := []string{"trigger", "function", "dml_backfill", "comment", "extension"}
		if !slices.Equal(gotConstructs, want) {
			t.Fatalf("danh sách CoverageGaps không khớp: nhận %v, kỳ vọng %v", gotConstructs, want)
		}
	})
}

func TestStmtClassifier_TC021DynamicAndUnknownFailClosed(t *testing.T) {
	t.Run("TC-021: DoStmt (DO $$ EXECUTE ... $$) trả Incomplete=true và FinalState=nil", func(t *testing.T) {
		inputs := []ClassifiedStatementInput{
			{File: "drizzle/0002.sql", Line: 1, Stmt: CreateTableStmt{
				Line: 1, Name: "orders", Columns: []ColumnSpec{{Name: "id", RawType: "bigint"}},
			}},
			{File: "drizzle/0002.sql", Line: 5, RawTag: "DoStmt"},
			{File: "drizzle/0002.sql", Line: 9, RawTag: "CommentStmt"},
		}
		res, err := EvaluateClassifiedStatements(NewSchemaModel(), inputs)
		if err != nil {
			t.Fatalf("có Lớp U phải trả Incomplete chứ không trả error: %v", err)
		}
		if !res.Incomplete || res.FinalState != nil || len(res.DynamicIssues) != 1 {
			t.Fatalf("TC-021 phải trả Incomplete=true, FinalState=nil, 1 DynamicIssue: %+v", res)
		}
		if res.DynamicIssues[0].Construct != "do_block" || res.DynamicIssues[0].Line != 5 {
			t.Fatalf("DynamicIssue của DoStmt sai: %+v", res.DynamicIssues[0])
		}
		if len(res.CoverageGaps) != 1 || res.CoverageGaps[0].Construct != "comment" {
			t.Fatalf("vẫn phải thu đủ CoverageGaps Lớp O đi kèm: %+v", res.CoverageGaps)
		}
	})

	t.Run("các biến thể Lớp U và RawTag lạ chứa PII phải fail-closed vào unsupported_statement với 0 rò rỉ", func(t *testing.T) {
		piiTrap := "SECRET_CCCD_012345678901"
		cases := []struct {
			in   ClassifiedStatementInput
			want string
		}{
			{ClassifiedStatementInput{Line: 1, RawTag: "CallStmt"}, "call_procedure"},
			{ClassifiedStatementInput{Line: 2, RawTag: "CreateTableAsStmt"}, "create_table_as"},
			{ClassifiedStatementInput{Line: 3, RawTag: "SelectStmt", SubKind: "select_into"}, "create_table_as"},
			{ClassifiedStatementInput{Line: 4, RawTag: "CreateTableLikeStmt"}, "create_table_derived"},
			{ClassifiedStatementInput{Line: 5, RawTag: "CreateTableInheritsStmt"}, "create_table_derived"},
			{ClassifiedStatementInput{Line: 6, RawTag: "AlterTableUnsupportedAction", SubKind: "attach_partition"}, "unsupported_alter_table"},
			{ClassifiedStatementInput{Line: 7, RawTag: "DropStmt", SubKind: "unknown_obj"}, "unsupported_statement"},
			{ClassifiedStatementInput{Line: 8, RawTag: "FuturePGStmt_" + piiTrap}, "unsupported_statement"},
		}
		for _, tc := range cases {
			got := ClassifyStatement(tc.in)
			if got.Class != ClassUnknownDynamic || got.DynamicIssue == nil || got.CoverageGap != nil || got.ApplyStmt != nil {
				t.Fatalf("đầu vào %+v phải vào Lớp U rời nhau: %+v", tc.in, got)
			}
			if got.DynamicIssue.Construct != tc.want || strings.Contains(got.DynamicIssue.Construct, piiTrap) {
				t.Fatalf("Construct Lớp U sai hoặc rò PII: nhận %q, kỳ vọng %q", got.DynamicIssue.Construct, tc.want)
			}
		}
	})
}

func TestStmtClassifier_DisjointClassesOAndApplyErrorPropagation(t *testing.T) {
	t.Run("kiểm đầy đủ allowlist Lớp O (DropStmt theo SubKind, View, Sequence, Grant, RLS, Check, Domain)", func(t *testing.T) {
		cases := []struct {
			in   ClassifiedStatementInput
			want string
		}{
			{ClassifiedStatementInput{RawTag: "DropStmt", SubKind: "trigger"}, "trigger"},
			{ClassifiedStatementInput{RawTag: "DropStmt", SubKind: "procedure"}, "function"},
			{ClassifiedStatementInput{RawTag: "InsertStmt"}, "dml_backfill"},
			{ClassifiedStatementInput{RawTag: "DeleteStmt"}, "dml_backfill"},
			{ClassifiedStatementInput{RawTag: "TruncateStmt"}, "dml_backfill"},
			{ClassifiedStatementInput{RawTag: "MergeStmt"}, "dml_backfill"},
			{ClassifiedStatementInput{RawTag: "DropStmt", SubKind: "extension"}, "extension"},
			{ClassifiedStatementInput{RawTag: "CreateSeqStmt"}, "sequence"},
			{ClassifiedStatementInput{RawTag: "DropStmt", SubKind: "sequence"}, "sequence"},
			{ClassifiedStatementInput{RawTag: "ViewStmt"}, "view"},
			{ClassifiedStatementInput{RawTag: "DropStmt", SubKind: "matview"}, "view"},
			{ClassifiedStatementInput{RawTag: "GrantStmt"}, "grant"},
			{ClassifiedStatementInput{RawTag: "CreatePolicyStmt"}, "rls_policy"},
			{ClassifiedStatementInput{RawTag: "AlterTableRLSStmt"}, "rls_policy"},
			{ClassifiedStatementInput{RawTag: "DropStmt", SubKind: "policy"}, "rls_policy"},
			{ClassifiedStatementInput{RawTag: "AlterTableCheckConstraintStmt"}, "check_constraint"},
			{ClassifiedStatementInput{RawTag: "CreateDomainStmt"}, "domain_type"},
			{ClassifiedStatementInput{RawTag: "DropStmt", SubKind: "domain"}, "domain_type"},
		}
		for _, tc := range cases {
			got := ClassifyStatement(tc.in)
			if got.Class != ClassOutOfModel || got.CoverageGap == nil || got.DynamicIssue != nil || got.ApplyStmt != nil {
				t.Fatalf("đầu vào %+v phải vào Lớp O rời nhau: %+v", tc.in, got)
			}
			if got.CoverageGap.Construct != tc.want {
				t.Fatalf("Construct Lớp O của %+v sai: nhận %q, kỳ vọng %q", tc.in, got.CoverageGap.Construct, tc.want)
			}
		}
	})

	t.Run("các lệnh trung tính vào Lớp M với ApplyStmt=nil và truyền tiếp ApplyError khi lệnh M lỗi", func(t *testing.T) {
		for _, tag := range []string{"TransactionStmt", "VariableSetStmt", "VariableResetStmt", "VariableShowStmt", "CreateSchemaStmt", "AlterTableValidateConstraintStmt", "SelectStmt"} {
			got := ClassifyStatement(ClassifiedStatementInput{RawTag: tag})
			if got.Class != ClassModel || got.ApplyStmt != nil || got.CoverageGap != nil || got.DynamicIssue != nil {
				t.Fatalf("lệnh trung tính %s phải vào Lớp M sạch: %+v", tag, got)
			}
		}
		_, err := EvaluateClassifiedStatements(NewSchemaModel(), []ClassifiedStatementInput{
			{File: "drizzle/0003.sql", Line: 4, Stmt: DropTableStmt{Line: 4, Targets: []TableTarget{{Name: "ghost"}}}},
		})
		assertApplyErr(t, err, ErrTableNotFound)
	})
}
