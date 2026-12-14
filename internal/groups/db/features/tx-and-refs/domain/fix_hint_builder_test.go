package domain

import (
	"strings"
	"testing"
)

func TestBuildTxSafeFixHint_PartitionedAndRegularConcurrently(t *testing.T) {
	t.Run("TC-023: bảng cha phân vùng gọi quy trình 3 bước ON ONLY -> ATTACH PARTITION song ngữ", func(t *testing.T) {
		v := TxViolation{
			Kind: TxViolationPartitionedConcurrently, Schema: "public", Table: "events",
			ObjectName: "idx_events_ts", Columns: []string{"ts"}, IsPartitionedTarget: true, InTransaction: true,
		}
		for _, lang := range []string{"en", "vi"} {
			hint := BuildTxSafeFixHint(v, TxFixHintContext{OutOfBandDir: "db/oob", StepTag: "0010", Lang: lang})
			if !strings.Contains(hint, "ON ONLY") || !strings.Contains(hint, "ATTACH PARTITION") || !strings.Contains(hint, "db/oob/0010_oob_indexes.sql") {
				t.Fatalf("gợi ý phân vùng (%s) thiếu 3 bước hoặc outOfBandDir:\n%s", lang, hint)
			}
			if strings.Contains(hint, `CONCURRENTLY "idx_events_ts" ON "public"."events"`) {
				t.Fatalf("không được xúi CONCURRENTLY trực tiếp lên bảng cha:\n%s", hint)
			}
		}
	})

	t.Run("TC-022 & E2-S3-T7: bảng thường gợi ý outOfBandDir tùy biến cùng lưu ý explicit tx và multi-statement batch", func(t *testing.T) {
		v := TxViolation{
			Kind: TxViolationCreateIndexConcurrently, Schema: "public", Table: "orders",
			ObjectName: "idx_orders_email", IsUnique: true, InTransaction: true, InExplicitTx: true, InMultiStmtBatch: true,
		}
		hintEN := BuildTxSafeFixHint(v, TxFixHintContext{OutOfBandDir: "migrations/oob/", StepTag: "0003_orders", Lang: "en"})
		hintVI := BuildTxSafeFixHint(v, TxFixHintContext{OutOfBandDir: "migrations/oob/", StepTag: "0003_orders", Lang: "vi"})
		for _, pair := range []struct{ lang, h, kwTx string }{
			{"en", hintEN, "BEGIN"}, {"vi", hintVI, "BEGIN"},
		} {
			if !strings.Contains(pair.h, "migrations/oob/0003_orders_oob_indexes.sql") ||
				!strings.Contains(pair.h, "--> statement-breakpoint") ||
				!strings.Contains(pair.h, pair.kwTx) {
				t.Fatalf("gợi ý (%s) thiếu outOfBandDir/breakpoint/BEGIN:\n%s", pair.lang, pair.h)
			}
		}
	})
}

func TestBuildTxSafeFixHint_DropReindexEnumAndRunnerNote(t *testing.T) {
	t.Run("phủ đủ DROP INDEX CONCURRENTLY, REINDEX CONCURRENTLY và ALTER TYPE ADD VALUE (0 rò literal BR-012)", func(t *testing.T) {
		ctx := TxFixHintContext{StepTag: "0005", Lang: "vi"}
		hDrop := BuildTxSafeFixHint(TxViolation{Kind: TxViolationDropIndexConcurrently, ObjectName: "idx_old", InTransaction: true}, ctx)
		hReidx := BuildTxSafeFixHint(TxViolation{Kind: TxViolationReindexConcurrently, ObjectName: "idx_live", InTransaction: true}, ctx)
		hEnum := BuildTxSafeFixHint(TxViolation{Kind: TxViolationUnsafeAddEnumValue, Schema: "billing", ObjectName: "plan_tier", InTransaction: true, InMultiStmtBatch: true}, ctx)
		if !strings.Contains(hDrop, "drizzle/out-of-band/0005_oob_cleanup.sql") || !strings.Contains(hDrop, "DROP INDEX CONCURRENTLY") {
			t.Fatalf("gợi ý DROP CONCURRENTLY sai: %s", hDrop)
		}
		if !strings.Contains(hReidx, "drizzle/out-of-band/0005_oob_maintenance.sql") || !strings.Contains(hReidx, "REINDEX") {
			t.Fatalf("gợi ý REINDEX CONCURRENTLY sai: %s", hReidx)
		}
		if !strings.Contains(hEnum, `"billing"."plan_tier"`) || !strings.Contains(hEnum, "COMMIT") || !strings.Contains(hEnum, "--> statement-breakpoint") {
			t.Fatalf("gợi ý ALTER TYPE ADD VALUE sai: %s", hEnum)
		}
	})

	t.Run("BuildRunnerTxClosedNoteHint cảnh báo song ngữ khi kịch bản tự đóng tx bọc ngoài", func(t *testing.T) {
		note := RunnerTxClosedNote{File: "drizzle/0004.sql", Line: 12}
		en := BuildRunnerTxClosedNoteHint(note, "en")
		vi := BuildRunnerTxClosedNoteHint(note, "vi")
		if !strings.Contains(en, "drizzle/0004.sql:12") || !strings.Contains(en, "COMMIT") ||
			!strings.Contains(vi, "drizzle/0004.sql:12") || !strings.Contains(vi, "COMMIT") {
			t.Fatalf("ghi chú RunnerTxClosedNote thiếu thông tin:\nEN=%s\nVI=%s", en, vi)
		}
	})
}
