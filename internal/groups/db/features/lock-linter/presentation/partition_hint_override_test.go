package presentation

import (
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/domain"
)

func TestOverridePartitionedIndexHint_TC023(t *testing.T) {
	r01, _ := domain.LookupSquawkRuleByID("NG-DB-SQK-R01")
	r02, _ := domain.LookupSquawkRuleByID("NG-DB-SQK-R02")
	pctx := PartitionHintContext{
		KnownPartitionedTables: map[string]bool{"public.events": true},
		OutOfBandDir:           "drizzle/out-of-band",
		FileStepTags:           map[string]string{"drizzle/0001_idx.sql": "0001_idx"},
	}

	t.Run("TC-023: NG-DB-SQK-R01 trên bảng cha phân vùng ghi đè sang gợi ý 3 bước en/vi, cấm xúi CONCURRENTLY trên bảng cha", func(t *testing.T) {
		item := application.LockLintFinding{
			Spec: r01, File: "drizzle/0001_idx.sql", StartLine: 2,
			Schema: "public", Table: "events", IndexName: "idx_events_ts",
			Columns: []string{"created_at"}, IsUnique: false,
		}
		for _, lang := range []string{"en", "vi"} {
			got := OverridePartitionedIndexHint(item, r01.SafeFixHintEN, lang, pctx)
			if !strings.Contains(got, "ON ONLY") || !strings.Contains(got, "ATTACH PARTITION") ||
				!strings.Contains(got, "drizzle/out-of-band/0001_idx_oob_indexes.sql") {
				t.Fatalf("(%s) gợi ý 3 bước phân vùng thiếu bước hoặc outOfBandDir:\n%s", lang, got)
			}
			if strings.Contains(got, `CONCURRENTLY "idx_events_ts" ON "public"."events"`) {
				t.Fatalf("(%s) vi phạm BR-022: xúi CONCURRENTLY trực tiếp lên bảng cha:\n%s", lang, got)
			}
		}
	})

	t.Run("bảng thường hoặc quy tắc không phải tạo chỉ mục giữ nguyên SafeFixHint mặc định", func(t *testing.T) {
		regular := application.LockLintFinding{Spec: r01, Schema: "public", Table: "users"}
		if got := OverridePartitionedIndexHint(regular, r01.SafeFixHintEN, "en", pctx); got != r01.SafeFixHintEN {
			t.Fatalf("bảng thường phải giữ gợi ý gốc, nhận: %s", got)
		}
		otherRule := application.LockLintFinding{Spec: r02, Schema: "public", Table: "events"}
		if got := OverridePartitionedIndexHint(otherRule, r02.SafeFixHintVI, "vi", pctx); got != r02.SafeFixHintVI {
			t.Fatalf("quy tắc không phải tạo chỉ mục phải giữ gợi ý gốc, nhận: %s", got)
		}
	})
}
