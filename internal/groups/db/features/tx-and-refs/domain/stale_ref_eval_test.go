package domain

import "testing"

func TestResolveNetDestructiveChanges_BatchDenoising(t *testing.T) {
	t.Run("khử nhiễu CREATE+DROP, ADD+RENAME, RENAME a->b->a và gộp chuỗi RENAME a->b->c / RENAME+DROP", func(t *testing.T) {
		ops := []DestructiveDDLOp{
			{Kind: OpCreateTable, File: "0001.sql", Line: 1, Table: "temp_x"},
			{Kind: OpAddColumn, File: "0001.sql", Line: 2, Table: "temp_x", ColName: "tmp_c"},
			{Kind: OpDropTable, File: "0001.sql", Line: 3, Table: "temp_x"},
			{Kind: OpAddColumn, File: "0001.sql", Line: 4, Table: "users", ColName: "draft_col"},
			{Kind: OpRenameColumn, File: "0001.sql", Line: 5, Table: "users", ColName: "draft_col", NewColName: "final_col"},
			{Kind: OpRenameColumn, File: "0001.sql", Line: 6, Table: "users", ColName: "nick", NewColName: "alias"},
			{Kind: OpRenameColumn, File: "0001.sql", Line: 7, Table: "users", ColName: "alias", NewColName: "nick"},
			{Kind: OpRenameColumn, File: "0001.sql", Line: 8, Table: "users", ColName: "phone", NewColName: "mobile"},
			{Kind: OpRenameColumn, File: "0001.sql", Line: 9, Table: "users", ColName: "mobile", NewColName: "contact_phone"},
			{Kind: OpRenameColumn, File: "0001.sql", Line: 10, Table: "users", ColName: "legacy", NewColName: "legacy_tmp"},
			{Kind: OpDropColumn, File: "0001.sql", Line: 11, Table: "users", ColName: "legacy_tmp"},
		}
		got := ResolveNetDestructiveChanges(ops)
		if len(got) != 2 {
			t.Fatalf("kỳ vọng đúng 2 thay đổi ròng (legacy drop & phone->contact_phone), nhận %d: %+v", len(got), got)
		}
		if got[0].Kind != NetDropColumn || got[0].OldColumn != "legacy" ||
			got[1].Kind != NetRenameColumn || got[1].OldColumn != "phone" || got[1].NewColumn != "contact_phone" {
			t.Fatalf("thay đổi ròng không khớp: %+v", got)
		}
	})

	t.Run("RENAME TABLE kèm DROP COLUMN trên bảng mới vẫn giữ gốc OldTable để bắt đủ tham chiếu", func(t *testing.T) {
		ops := []DestructiveDDLOp{
			{Kind: OpRenameTable, File: "0002.sql", Line: 1, Table: "old_orders", NewTable: "orders"},
			{Kind: OpDropColumn, File: "0002.sql", Line: 2, Table: "orders", ColName: "legacy_code"},
		}
		got := ResolveNetDestructiveChanges(ops)
		if len(got) != 2 || got[0].Kind != NetRenameTable || got[1].Kind != NetDropColumn ||
			got[1].OldTable != "old_orders" || got[1].NewTable != "orders" || got[1].OldColumn != "legacy_code" {
			t.Fatalf("theo dõi gốc OldTable sau RENAME TABLE sai: %+v", got)
		}
	})
}

func TestEvaluateStaleReferences_ThreeSourcesAndTC024TC025(t *testing.T) {
	t.Run("TC-024 & 3 nguồn độc lập: Snapshot, SchemaObject (bỏ qua constraint nội bộ bảng bị drop) và TS snake<->camel", func(t *testing.T) {
		in := StaleRefEvalInput{
			DDLChanges: []DestructiveDDLOp{
				{Kind: OpDropColumn, File: "0003.sql", Line: 2, Schema: "public", Table: "sessions", ColName: "legacy_token"},
				{Kind: OpDropTable, File: "0003.sql", Line: 5, Schema: "public", Table: "obsolete_logs"},
			},
			LatestSnapshot: &SnapshotRefModel{Tables: map[string]SnapshotTableRef{
				"public.sessions": {
					Schema: "public", Name: "sessions",
					Columns:      []string{"id", "legacy_token"},
					IndexColumns: map[string][]string{"idx_sessions_legacy": {"legacy_token"}},
				},
			}},
			RemainingSchemaRefs: []RemainingRefItem{
				{Kind: "index", Name: "idx_live_legacy", Schema: "public", Table: "sessions", Columns: []string{"legacy_token"}, File: "0001.sql", Line: 9},
				{Kind: "fk", Name: "fk_audit_obsolete", Schema: "public", Table: "audits", Columns: []string{"log_id"}, RefSchema: "public", RefTable: "obsolete_logs", RefColumns: []string{"id"}, File: "0001.sql", Line: 12},
				{Kind: "pk", Name: "obsolete_logs_pkey", Schema: "public", Table: "obsolete_logs", Columns: []string{"id"}, File: "0001.sql", Line: 15},
			},
			TSStaticReferences: []TSStaticReference{
				{File: "src/auth/session.ts", Line: 22, Column: 14, TableName: "sessions", PropertyName: "legacyToken"},
				{File: "src/db/schema.ts", Line: 8, Column: 3, TableName: "sessions", PropertyName: "token", SQLColumnName: "legacy_token"},
				{File: "src/db/schema.ts", Line: 9, Column: 3, TableName: "sessions", PropertyName: "legacyToken", SQLColumnName: "active_token"},
			},
		}
		res := EvaluateStaleReferences(in)
		if len(res.Violations) != 6 {
			t.Fatalf("kỳ vọng 6 StaleRefViolation (2 snapshot + 2 schema_object + 2 TS), nhận %d: %+v", len(res.Violations), res.Violations)
		}
		if len(res.RollingDeployAdvisories) != 0 {
			t.Fatalf("khi cả 2 thay đổi đều còn vi phạm tồn đọng thì không phát RollingDeployAdvisory: %+v", res.RollingDeployAdvisories)
		}
		for _, v := range res.Violations {
			if !v.NeedsExpandContract {
				t.Fatalf("mọi StaleRefViolation phải bật NeedsExpandContract=true: %+v", v)
			}
		}
	})

	t.Run("TC-025 & sạch tham chiếu: lọc dynamicQueryRef theo bảng bị tác động và phát RollingDeployAdvisory", func(t *testing.T) {
		in := StaleRefEvalInput{
			DDLChanges: []DestructiveDDLOp{
				{Kind: OpDropColumn, File: "0004.sql", Line: 3, Schema: "public", Table: "orders", ColName: "coupon_code"},
			},
			TSDynamicQueryRefs: []TSDynamicQueryRef{
				{File: "src/reports/orders.ts", Line: 19, Column: 10, Construct: "sql.raw", ReferencedTables: []string{"orders"}},
				{File: "src/reports/audit.ts", Line: 7, Column: 5, Construct: "sql.raw", ReferencedTables: []string{"audit_logs"}},
			},
		}
		res := EvaluateStaleReferences(in)
		if len(res.Violations) != 0 || len(res.RollingDeployAdvisories) != 1 {
			t.Fatalf("ca sạch tham chiếu phải trả 0 violation và 1 RollingDeployAdvisory: %+v", res)
		}
		if len(res.DynamicRefGaps) != 1 || res.DynamicRefGaps[0].Category != "dynamicQueryRef" || res.DynamicRefGaps[0].Table != "orders" {
			t.Fatalf("TC-025 phải chỉ lọc dynamicQueryRef trên bảng orders: %+v", res.DynamicRefGaps)
		}
	})
}

func TestResolveNetDestructiveChanges_DropThenRecreate(t *testing.T) {
	t.Run("xoa roi tao lai bang hoac cot trong lich su duoc triet tieu khong bao loi gia", func(t *testing.T) {
		ops := []DestructiveDDLOp{
			{Kind: OpDropTable, File: "0001.sql", Line: 1, Schema: "public", Table: "account"},
			{Kind: OpCreateTable, File: "0002.sql", Line: 1, Schema: "public", Table: "account"},
			{Kind: OpDropColumn, File: "0003.sql", Line: 1, Schema: "public", Table: "users", ColName: "avatar"},
			{Kind: OpAddColumn, File: "0004.sql", Line: 1, Schema: "public", Table: "users", ColName: "avatar"},
			{Kind: OpDropColumn, File: "0005.sql", Line: 1, Schema: "public", Table: "users", ColName: "obsolete_col"},
		}
		net := ResolveNetDestructiveChanges(ops)
		if len(net) != 1 || net[0].OldTable != "users" || net[0].OldColumn != "obsolete_col" {
			t.Fatalf("xóa rồi tạo lại phải triệt tiêu, chỉ còn obsolete_col; nhận %+v", net)
		}
	})
}
