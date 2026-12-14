package application

import (
	"context"
	"errors"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/domain"
)

type fakeTxRefsPort struct {
	sqlFiles    map[string]ExtractedSQLFile
	parseFails  map[string]*SQLParseFailure
	sqlErrs     map[string]error
	tsOut       TSScanOutput
	tsErr       error
	tsScanCalls int
}

func (f *fakeTxRefsPort) LoadAndExtractSQL(_ context.Context, path string) (ExtractedSQLFile, *SQLParseFailure, error) {
	if pf := f.parseFails[path]; pf != nil {
		return ExtractedSQLFile{}, pf, nil
	}
	if err := f.sqlErrs[path]; err != nil {
		return ExtractedSQLFile{}, nil, err
	}
	return f.sqlFiles[path], nil, nil
}

func (f *fakeTxRefsPort) ScanTypeScript(_ context.Context) (TSScanOutput, error) {
	f.tsScanCalls++
	return f.tsOut, f.tsErr
}

func TestCheckTxAndReferences_ZeroTSOverheadAndPartitionHistory(t *testing.T) {
	t.Run("không gọi ScanTypeScript (0 lần) khi chỉ có CREATE TABLE/ADD COLUMN và kế thừa bảng phân vùng từ lịch sử", func(t *testing.T) {
		port := &fakeTxRefsPort{
			sqlFiles: map[string]ExtractedSQLFile{
				"drizzle/0000_init.sql": {Path: "drizzle/0000_init.sql", PartitionedTables: []string{"public.events"}},
				"drizzle/0001_idx.sql": {
					Path: "drizzle/0001_idx.sql",
					TxStmts: []domain.TxStatementInput{
						{Kind: domain.TxStmtCreateIndexConcurrently, File: "drizzle/0001_idx.sql", Line: 1, Schema: "public", Table: "events", ObjectName: "idx_events_ts", BatchStmtCount: 1},
					},
					DDLOps: []domain.DestructiveDDLOp{{Kind: domain.OpAddColumn, File: "drizzle/0001_idx.sql", Line: 1, Table: "events", ColName: "tag"}},
				},
			},
		}
		out := NewCheckTxAndReferences(port).Execute(context.Background(), CheckTxRefsInput{
			RunnerWrapsInTx: true, OutOfBandDir: "drizzle/out-of-band",
			HistorySQLPaths: []string{"drizzle/0000_init.sql"},
			TargetFiles:     []SQLTargetSpec{{Path: "drizzle/0001_idx.sql", StepTag: "0001_idx"}},
		})
		if port.tsScanCalls != 0 {
			t.Fatalf("không có DROP/RENAME ròng nên cấm gọi ScanTypeScript, thực tế gọi %d lần", port.tsScanCalls)
		}
		if len(out.TxViolations) != 1 || out.TxViolations[0].Violation.Kind != domain.TxViolationPartitionedConcurrently || out.TSSnapshotCovered {
			t.Fatalf("phải bắt bảng cha phân vùng kế thừa từ lịch sử: %+v", out)
		}
	})
}

func TestCheckTxAndReferences_TC024TC025AndGuards(t *testing.T) {
	t.Run("gọi ScanTypeScript khi có DROP COLUMN ròng, tách bạch độ phủ SQL/TS và trả đủ StaleRef/DynamicRefGap", func(t *testing.T) {
		port := &fakeTxRefsPort{
			sqlFiles: map[string]ExtractedSQLFile{
				"drizzle/0002_drop.sql": {
					Path: "drizzle/0002_drop.sql",
					DDLOps: []domain.DestructiveDDLOp{
						{Kind: domain.OpDropColumn, File: "drizzle/0002_drop.sql", Line: 1, Table: "sessions", ColName: "legacy_token"},
					},
				},
			},
			tsOut: TSScanOutput{
				StaticRefs:       []domain.TSStaticReference{{File: "src/repo.ts", Line: 10, Column: 5, TableName: "sessions", PropertyName: "legacyToken"}},
				DynamicRefs:      []domain.TSDynamicQueryRef{{File: "src/raw.ts", Line: 8, Column: 3, Construct: "sql.raw", ReferencedTables: []string{"sessions"}}},
				ScannedFileCount: 2,
			},
		}
		out := NewCheckTxAndReferences(port).Execute(context.Background(), CheckTxRefsInput{
			TargetFiles:    []SQLTargetSpec{{Path: "drizzle/0002_drop.sql", StepTag: "0002_drop"}},
			LatestSnapshot: &domain.SnapshotRefModel{Tables: map[string]domain.SnapshotTableRef{}},
		})
		if port.tsScanCalls != 1 || !out.SQLSnapshotCovered || !out.TSSnapshotCovered || out.TSScannedFileCount != 2 {
			t.Fatalf("độ phủ tách bạch SQL/TS sai: calls=%d out=%+v", port.tsScanCalls, out)
		}
		if len(out.StaleRefResult.Violations) != 1 || len(out.StaleRefResult.DynamicRefGaps) != 1 {
			t.Fatalf("phải trả 1 StaleRefViolation và 1 DynamicRefGap: %+v", out.StaleRefResult)
		}
	})

	t.Run("fail-closed sang Incomplete khi ctx hủy, port nil, lỗi parse SQL hoặc lỗi ScanTypeScript", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if !NewCheckTxAndReferences(&fakeTxRefsPort{}).Execute(ctx, CheckTxRefsInput{}).Incomplete {
			t.Fatalf("ctx hủy phải trả Incomplete")
		}
		if !NewCheckTxAndReferences(nil).Execute(context.Background(), CheckTxRefsInput{}).Incomplete {
			t.Fatalf("port nil phải trả Incomplete")
		}
		portErr := &fakeTxRefsPort{
			sqlFiles: map[string]ExtractedSQLFile{
				"0003.sql": {Path: "0003.sql", DDLOps: []domain.DestructiveDDLOp{{Kind: domain.OpDropTable, File: "0003.sql", Line: 1, Table: "old_t"}}},
			},
			parseFails: map[string]*SQLParseFailure{"bad.sql": {File: "bad.sql", Line: 1, Category: "syntax_error"}},
			tsErr:      errors.New("io denied"),
		}
		out := NewCheckTxAndReferences(portErr).Execute(context.Background(), CheckTxRefsInput{
			HistorySQLPaths: []string{"bad.sql"},
			TargetFiles:     []SQLTargetSpec{{Path: "0003.sql", StepTag: "0003"}},
		})
		if !out.Incomplete || len(out.ParseFailures) != 1 || len(out.IncompleteReasons) < 2 {
			t.Fatalf("lỗi parse + lỗi ScanTypeScript phải fail-closed Incomplete: %+v", out)
		}
	})
}

func TestCheckTxAndReferences_GroupByStepAndLoadErrors(t *testing.T) {
	t.Run("GroupDDLOpsByStep tách theo từng StepTag, hỗ trợ KnownPartitionedTables và lỗi đọc tệp", func(t *testing.T) {
		port := &fakeTxRefsPort{
			sqlFiles: map[string]ExtractedSQLFile{
				"0000.sql": {Path: "0000.sql", DDLOps: []domain.DestructiveDDLOp{{Kind: domain.OpCreateTable, File: "0000.sql", Line: 1, Table: "orders"}}},
				"0001.sql": {Path: "0001.sql", DDLOps: []domain.DestructiveDDLOp{
					{Kind: domain.OpDropColumn, File: "0001.sql", Line: 1, Table: "orders", ColName: "old_c"},
					{Kind: domain.OpRenameColumn, File: "0001.sql", Line: 2, Table: "orders", ColName: "a", NewColName: "b"},
					{Kind: domain.OpRenameTable, File: "0001.sql", Line: 3, Table: "legacy", NewTable: "modern"},
					{Kind: domain.OpDropTable, File: "0001.sql", Line: 4, Table: "obsolete"},
				}, DroppedTables: []string{"public.events"}},
			},
			parseFails: map[string]*SQLParseFailure{"bad_target.sql": {File: "bad_target.sql", Line: 1, Category: "syntax_error"}},
			sqlErrs:    map[string]error{"hist_err.sql": errors.New("eof"), "target_err.sql": errors.New("eof")},
		}
		out := NewCheckTxAndReferences(port).Execute(context.Background(), CheckTxRefsInput{
			GroupDDLOpsByStep:      true,
			KnownPartitionedTables: map[string]bool{"public.events": true},
			HistorySQLPaths:        []string{"hist_err.sql"},
			TargetFiles: []SQLTargetSpec{
				{Path: "0000.sql", StepTag: "0000"},
				{Path: "0001.sql"},
				{Path: "bad_target.sql", StepTag: "bad"},
				{Path: "target_err.sql", StepTag: "err"},
			},
		})
		if !out.Incomplete || len(out.StaleRefResult.NetChanges) != 4 || port.tsScanCalls != 1 {
			t.Fatalf("GroupDDLOpsByStep phải giữ đủ 4 thay đổi ròng và fail-closed các lỗi đọc/parse: %+v", out)
		}
	})

	t.Run("GroupDDLOpsByStep triet tieu DROP roi CREATE o buoc sau nhung giu CREATE roi DROP", func(t *testing.T) {
		port := &fakeTxRefsPort{
			sqlFiles: map[string]ExtractedSQLFile{
				"0000.sql": {Path: "0000.sql", DDLOps: []domain.DestructiveDDLOp{
					{Kind: domain.OpCreateTable, File: "0000.sql", Line: 1, Table: "legacy_tbl"},
					{Kind: domain.OpDropTable, File: "0000.sql", Line: 2, Table: "reborn_tbl"},
				}},
				"0001.sql": {Path: "0001.sql", DDLOps: []domain.DestructiveDDLOp{
					{Kind: domain.OpCreateTable, File: "0001.sql", Line: 1, Table: "reborn_tbl"},
					{Kind: domain.OpDropTable, File: "0001.sql", Line: 2, Table: "legacy_tbl"},
				}},
			},
		}
		out := NewCheckTxAndReferences(port).Execute(context.Background(), CheckTxRefsInput{
			GroupDDLOpsByStep: true,
			TargetFiles: []SQLTargetSpec{
				{Path: "0000.sql", StepTag: "0000"},
				{Path: "0001.sql", StepTag: "0001"},
			},
		})
		if out.Incomplete || len(out.StaleRefResult.NetChanges) != 1 || out.StaleRefResult.NetChanges[0].OldTable != "legacy_tbl" {
			t.Fatalf("kỳ vọng chỉ còn legacy_tbl sau khi triệt tiêu reborn_tbl: %+v", out.StaleRefResult.NetChanges)
		}
	})
}
