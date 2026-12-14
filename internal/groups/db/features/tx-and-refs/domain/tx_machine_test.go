package domain

import (
	"fmt"
	"strings"
	"testing"
)

func TestEvaluateTxSafety_TC022ConcurrentlyAndOutOfBand(t *testing.T) {
	t.Run("TC-022a: RunnerWrapsInTx=true gặp CREATE INDEX CONCURRENTLY phát sinh vi phạm", func(t *testing.T) {
		cfg := TxMachineConfig{RunnerWrapsInTx: true, IsOutOfBandFile: false}
		res := EvaluateTxSafety(cfg, []TxStatementInput{
			{
				Kind: TxStmtCreateIndexConcurrently, File: "drizzle/0003.sql", Line: 4, Column: 1,
				Schema: "public", Table: "orders", ObjectName: "idx_orders_email",
				Columns: []string{"email"}, IsUnique: true, BatchStmtCount: 1,
			},
		})
		if len(res.Violations) != 1 {
			t.Fatalf("kỳ vọng 1 vi phạm, nhận %d: %+v", len(res.Violations), res.Violations)
		}
		v := res.Violations[0]
		if v.Kind != TxViolationCreateIndexConcurrently || !v.InTransaction || v.InExplicitTx || v.InMultiStmtBatch || !v.IsUnique {
			t.Fatalf("metadata vi phạm TC-022a sai: %+v", v)
		}
		if !res.EndedInTransaction || res.RunnerTxClosedByScript {
			t.Fatalf("trạng thái kết thúc giao dịch sai: %+v", res)
		}
	})

	t.Run("TC-022b: tệp outOfBandDir chạy CREATE INDEX CONCURRENTLY đơn lẻ hợp lệ 0 vi phạm", func(t *testing.T) {
		cfg := TxMachineConfig{RunnerWrapsInTx: true, IsOutOfBandFile: true}
		res := EvaluateTxSafety(cfg, []TxStatementInput{
			{Kind: TxStmtCreateIndexConcurrently, File: "drizzle/out-of-band/0003.sql", Line: 1, Table: "orders", ObjectName: "idx_orders_email", BatchStmtCount: 1},
		})
		if len(res.Violations) != 0 || res.EndedInTransaction {
			t.Fatalf("tệp outOfBandDir đơn lẻ không được báo vi phạm: %+v", res)
		}
	})
}

func TestEvaluateTxSafety_BR021TxTransitionsAndBatch(t *testing.T) {
	t.Run("BR-021: kịch bản tự COMMIT thoát tx bọc ngoài rồi chạy CONCURRENTLY ghi nhận RunnerTxClosedByScript", func(t *testing.T) {
		cfg := TxMachineConfig{RunnerWrapsInTx: true}
		res := EvaluateTxSafety(cfg, []TxStatementInput{
			{Kind: TxStmtCommit, File: "drizzle/0004.sql", Line: 1, BatchStmtCount: 1},
			{Kind: TxStmtCreateIndexConcurrently, File: "drizzle/0004.sql", Line: 2, Table: "orders", ObjectName: "idx_a", BatchStmtCount: 1},
			{Kind: TxStmtBegin, File: "drizzle/0004.sql", Line: 3, BatchStmtCount: 1},
		})
		if len(res.Violations) != 0 || !res.RunnerTxClosedByScript || len(res.RunnerTxClosedNotes) != 1 || res.RunnerTxClosedNotes[0].Line != 1 || !res.EndedInTransaction {
			t.Fatalf("xử lý COMMIT mở thoát tx bọc ngoài sai: %+v", res)
		}
	})

	t.Run("BR-021: outOfBandDir tự mở BEGIN và SAVEPOINT vẫn giữ trạng thái inTx", func(t *testing.T) {
		cfg := TxMachineConfig{RunnerWrapsInTx: true, IsOutOfBandFile: true}
		res := EvaluateTxSafety(cfg, []TxStatementInput{
			{Kind: TxStmtBegin, File: "oob.sql", Line: 1, BatchStmtCount: 1},
			{Kind: TxStmtSavepoint, File: "oob.sql", Line: 2, BatchStmtCount: 1},
			{Kind: TxStmtDropIndexConcurrently, File: "oob.sql", Line: 3, ObjectName: "idx_old", BatchStmtCount: 1},
			{Kind: TxStmtReindexConcurrently, File: "oob.sql", Line: 4, ObjectName: "idx_live", BatchStmtCount: 1},
			{Kind: TxStmtRollback, File: "oob.sql", Line: 5, BatchStmtCount: 1},
		})
		if len(res.Violations) != 2 || res.Violations[0].Kind != TxViolationDropIndexConcurrently || !res.Violations[0].InExplicitTx ||
			res.Violations[1].Kind != TxViolationReindexConcurrently || res.RunnerTxClosedByScript || res.EndedInTransaction {
			t.Fatalf("outOfBandDir tự mở BEGIN/SAVEPOINT phải bắt đủ DROP/REINDEX CONCURRENTLY: %+v", res)
		}
	})

	t.Run("RunnerWrapsInTx=false nhưng gộp nhiều lệnh trong 1 batch vẫn bắt CONCURRENTLY", func(t *testing.T) {
		cfg := TxMachineConfig{RunnerWrapsInTx: false}
		res := EvaluateTxSafety(cfg, []TxStatementInput{
			{Kind: TxStmtOther, File: "0005.sql", Line: 1, BatchIndex: 0, BatchStmtCount: 2},
			{Kind: TxStmtCreateIndexConcurrently, File: "0005.sql", Line: 2, Table: "users", ObjectName: "idx_u", BatchIndex: 0, BatchStmtCount: 2},
		})
		if len(res.Violations) != 1 || res.Violations[0].Kind != TxViolationCreateIndexConcurrently || !res.Violations[0].InMultiStmtBatch || res.Violations[0].InTransaction {
			t.Fatalf("multi-statement batch với CONCURRENTLY phải bị bắt: %+v", res)
		}
	})
}

func TestEvaluateTxSafety_AlterTypeAddValueAndBR012(t *testing.T) {
	t.Run("dùng giá trị enum mới ngay trong cùng giao dịch hoặc cùng batch bị bắt và 0 rò literal BR-012", func(t *testing.T) {
		secretToken := "SECRET_ENUM_LITERAL_998877"
		cfg := TxMachineConfig{RunnerWrapsInTx: true}
		res := EvaluateTxSafety(cfg, []TxStatementInput{
			{Kind: TxStmtAlterTypeAddValue, File: "0006.sql", Line: 1, Schema: "public", ObjectName: "order_status", EnumValueToken: secretToken, BatchStmtCount: 1},
			{Kind: TxStmtOther, File: "0006.sql", Line: 2, ReferencedTokens: []string{secretToken}, BatchStmtCount: 1},
		})
		if len(res.Violations) != 1 || res.Violations[0].Kind != TxViolationUnsafeAddEnumValue || res.Violations[0].ObjectName != "order_status" {
			t.Fatalf("phải bắt TxViolationUnsafeAddEnumValue: %+v", res)
		}
		if strings.Contains(fmt.Sprintf("%+v", res.Violations[0]), secretToken) {
			t.Fatalf("vi phạm BR-012: rò literal enum vào TxViolation: %+v", res.Violations[0])
		}
	})

	t.Run("ADD VALUE đứng độc lập hoặc dùng sau COMMIT/batch mới không báo động giả", func(t *testing.T) {
		resCommitted := EvaluateTxSafety(TxMachineConfig{RunnerWrapsInTx: true}, []TxStatementInput{
			{Kind: TxStmtAlterTypeAddValue, File: "0007.sql", Line: 1, ObjectName: "status", EnumValueToken: "urgent", BatchStmtCount: 1},
			{Kind: TxStmtCommit, File: "0007.sql", Line: 2, BatchStmtCount: 1},
			{Kind: TxStmtOther, File: "0007.sql", Line: 3, ReferencedTokens: []string{"urgent"}, BatchStmtCount: 1},
		})
		if len(resCommitted.Violations) != 0 {
			t.Fatalf("dùng enum sau COMMIT không được báo vi phạm: %+v", resCommitted.Violations)
		}
		resMultiBatch := EvaluateTxSafety(TxMachineConfig{RunnerWrapsInTx: false}, []TxStatementInput{
			{Kind: TxStmtAlterTypeAddValue, File: "0008.sql", Line: 1, ObjectName: "status", EnumValueToken: "urgent", BatchIndex: 0, BatchStmtCount: 2},
			{Kind: TxStmtOther, File: "0008.sql", Line: 2, ReferencedTokens: []string{"urgent"}, BatchIndex: 0, BatchStmtCount: 2},
			{Kind: TxStmtOther, File: "0008.sql", Line: 3, ReferencedTokens: []string{"urgent"}, BatchIndex: 1, BatchStmtCount: 1},
		})
		if len(resMultiBatch.Violations) != 1 || !resMultiBatch.Violations[0].InMultiStmtBatch || resMultiBatch.Violations[0].Line != 2 {
			t.Fatalf("chỉ lệnh trong cùng multi-statement batch mới được báo lỗi: %+v", resMultiBatch.Violations)
		}
	})
}

func TestEvaluateTxSafety_PartitionedParentConcurrently(t *testing.T) {
	t.Run("bảng cha phân vùng (từ config hoặc CREATE TABLE PARTITION BY) luôn bị chặn CONCURRENTLY kể cả ngoài tx", func(t *testing.T) {
		cfg := TxMachineConfig{
			RunnerWrapsInTx:        false,
			KnownPartitionedTables: map[string]bool{`"Events"`: true, "analytics.logs": true},
		}
		res := EvaluateTxSafety(cfg, []TxStatementInput{
			{Kind: TxStmtCreatePartitionedTable, File: "0009.sql", Line: 1, Schema: "billing", Table: "invoices", BatchStmtCount: 1},
			{Kind: TxStmtCreateIndexConcurrently, File: "0009.sql", Line: 2, Table: "events", ObjectName: "idx_events_ts", Columns: []string{"ts"}, BatchStmtCount: 1},
			{Kind: TxStmtCreateIndexConcurrently, File: "0009.sql", Line: 3, Schema: "billing", Table: "invoices", ObjectName: "idx_inv_at", BatchStmtCount: 1},
			{Kind: TxStmtCreateIndexConcurrently, File: "0009.sql", Line: 4, Schema: "analytics", Table: "logs", ObjectName: "idx_logs_at", BatchStmtCount: 1},
		})
		if len(res.Violations) != 3 {
			t.Fatalf("kỳ vọng 3 vi phạm bảng phân vùng, nhận %d: %+v", len(res.Violations), res.Violations)
		}
		for _, v := range res.Violations {
			if v.Kind != TxViolationPartitionedConcurrently || !v.IsPartitionedTarget || v.InTransaction {
				t.Fatalf("vi phạm bảng cha phân vùng sai metadata: %+v", v)
			}
		}
	})
}
