package application

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeLockLinterPort struct {
	files        map[string][]byte
	readErrs     map[string]error
	squawkRes    SubtoolRunResult
	squawkErr    error
	targets      []TargetLineSpan
	lastReceived []SanitizedSQLFile
}

func (f *fakeLockLinterPort) ReadSQLFile(_ context.Context, relPath string) ([]byte, error) {
	if err := f.readErrs[relPath]; err != nil {
		return nil, err
	}
	return f.files[relPath], nil
}

func (f *fakeLockLinterPort) RunSquawk(_ context.Context, files []SanitizedSQLFile) (SubtoolRunResult, error) {
	f.lastReceived = files
	return f.squawkRes, f.squawkErr
}

func (f *fakeLockLinterPort) ExtractTargets(_ string) []TargetLineSpan {
	return f.targets
}

func TestRunAuxiliaryLockLinter_ScrubDedupFilterAndTargets(t *testing.T) {
	t.Run("tẩy squawk-ignore trước khi gọi Squawk, khử trùng R02, lọc rule ngoài danh mục và gắn TargetObject", func(t *testing.T) {
		port := &fakeLockLinterPort{
			files: map[string][]byte{
				"drizzle/0001.sql": []byte("-- squawk-ignore constraint-missing-not-valid\nALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (uid) REFERENCES users(id);\n"),
			},
			squawkRes: SubtoolRunResult{Issues: []RawLintIssue{
				{File: "drizzle/0001.sql", StartLine: 2, EndLine: 2, Column: 1, RuleName: "constraint-missing-not-valid"},
				{File: "drizzle/0001.sql", StartLine: 2, EndLine: 2, Column: 1, RuleName: "adding-foreign-key-constraint"},
				{File: "drizzle/0001.sql", StartLine: 2, EndLine: 2, Column: 1, RuleName: "prefer-robust-stmts"},
				{File: "drizzle/0001.sql", StartLine: 2, EndLine: 2, Column: 1, RuleName: "prefer-text-field"},
			}},
			targets: []TargetLineSpan{{StartLine: 2, EndLine: 2, Schema: "public", Table: "orders", Operation: "alter_table"}},
		}
		out := NewRunAuxiliaryLockLinter(port).Execute(context.Background(), RunLockLinterInput{
			Enabled: true, TargetFiles: []string{"drizzle/0001.sql"}, NonDrizzleProfile: "prisma",
		})
		if out.Err != nil || out.Incomplete || out.ScrubbedCount != 1 || out.NonDrizzleProfile != "prisma" {
			t.Fatalf("kết quả tổng thể sai: %+v", out)
		}
		if len(port.lastReceived) != 1 || strings.Contains(string(port.lastReceived[0].SanitizedSQL), "squawk-ignore") {
			t.Fatalf("chưa tẩy squawk-ignore trước khi gửi Squawk: %+v", port.lastReceived)
		}
		if len(out.Findings) != 1 || out.Findings[0].Spec.RuleID != "NG-DB-SQK-R02" || out.Findings[0].Table != "orders" {
			t.Fatalf("phải khử trùng còn 1 NG-DB-SQK-R02 gắn bảng orders: %+v", out.Findings)
		}
	})

	t.Run("ON ONLY trên bảng cha phân vùng triệt tiêu NG-DB-SQK-R01 giả, còn trên bảng thường vẫn giữ cảnh báo", func(t *testing.T) {
		port := &fakeLockLinterPort{
			files: map[string][]byte{
				"drizzle/0002.sql": []byte("CREATE INDEX idx_ev_ts ON ONLY public.events (ts);\nCREATE INDEX idx_u_email ON ONLY public.users (email);\n"),
			},
			squawkRes: SubtoolRunResult{Issues: []RawLintIssue{
				{File: "drizzle/0002.sql", StartLine: 1, EndLine: 1, Column: 1, RuleName: "require-concurrent-index-creation"},
				{File: "drizzle/0002.sql", StartLine: 2, EndLine: 2, Column: 1, RuleName: "require-concurrent-index-creation"},
			}},
			targets: []TargetLineSpan{
				{StartLine: 1, EndLine: 1, Schema: "public", Table: "events", Operation: "create_index", IndexName: "idx_ev_ts", Columns: []string{"ts"}, OnOnly: true},
				{StartLine: 2, EndLine: 2, Schema: "public", Table: "users", Operation: "create_index", IndexName: "idx_u_email", Columns: []string{"email"}, OnOnly: true},
			},
		}
		out := NewRunAuxiliaryLockLinter(port).Execute(context.Background(), RunLockLinterInput{
			Enabled:                true,
			TargetFiles:            []string{"drizzle/0002.sql"},
			KnownPartitionedTables: map[string]bool{"public.events": true},
		})
		if len(out.Findings) != 1 || out.Findings[0].Table != "users" || out.Findings[0].IndexName != "idx_u_email" {
			t.Fatalf("ON ONLY trên bảng cha phân vùng phải bỏ qua và chỉ giữ cảnh báo trên bảng thường users: %+v", out.Findings)
		}
	})
}

func TestRunAuxiliaryLockLinter_TC027TC028AndGuards(t *testing.T) {
	t.Run("TC-027 trả Err không nuốt lỗi, TC-028 MissingBinary/TimedOut/ctx hủy/port nil trả Incomplete", func(t *testing.T) {
		p27 := &fakeLockLinterPort{
			files:     map[string][]byte{"a.sql": []byte("SELECT 1;")},
			squawkErr: errors.New("ERR_SUBTOOL_HASH_MISMATCH: mismatch"),
		}
		out27 := NewRunAuxiliaryLockLinter(p27).Execute(context.Background(), RunLockLinterInput{Enabled: true, TargetFiles: []string{"a.sql"}})
		if out27.Err == nil || !strings.Contains(out27.Err.Error(), "ERR_SUBTOOL_HASH_MISMATCH") {
			t.Fatalf("TC-027 phải truyền thẳng Err: %+v", out27)
		}

		p28 := &fakeLockLinterPort{files: map[string][]byte{"a.sql": []byte("SELECT 1;")}, squawkRes: SubtoolRunResult{MissingBinary: true}}
		if out28 := NewRunAuxiliaryLockLinter(p28).Execute(context.Background(), RunLockLinterInput{Enabled: true, TargetFiles: []string{"a.sql"}}); !out28.Incomplete || out28.Err != nil {
			t.Fatalf("TC-028 MissingBinary phải trả Incomplete=true err=nil: %+v", out28)
		}

		pTO := &fakeLockLinterPort{files: map[string][]byte{"a.sql": []byte("SELECT 1;")}, squawkRes: SubtoolRunResult{TimedOut: true}}
		if outTO := NewRunAuxiliaryLockLinter(pTO).Execute(context.Background(), RunLockLinterInput{Enabled: true, TargetFiles: []string{"a.sql"}}); !outTO.Incomplete {
			t.Fatalf("TimedOut phải trả Incomplete=true: %+v", outTO)
		}

		if !NewRunAuxiliaryLockLinter(nil).Execute(context.Background(), RunLockLinterInput{Enabled: true, TargetFiles: []string{"a.sql"}}).Incomplete {
			t.Fatalf("port nil phải trả Incomplete")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if !NewRunAuxiliaryLockLinter(p28).Execute(ctx, RunLockLinterInput{Enabled: true, TargetFiles: []string{"a.sql"}}).Incomplete {
			t.Fatalf("ctx hủy phải trả Incomplete")
		}
	})
}
