package partitionhint

import (
	"strings"
	"testing"
)

func TestBuildThreeStepPartitionIndexHint_TC023(t *testing.T) {
	t.Run("TC-023: bảng cha phân vùng public.events sinh đủ 3 bước en/vi và tuyệt đối không xúi CONCURRENTLY trên bảng cha", func(t *testing.T) {
		for _, lang := range []string{"en", "vi"} {
			got := BuildThreeStepPartitionIndexHint(PartitionIndexSpec{
				Schema: "public", ParentTable: "events", IndexName: "idx_events_created_at",
				Columns: []string{"created_at"}, IsUnique: false,
				OutOfBandDir: "drizzle/out-of-band", StepTag: "0004_events", Lang: lang,
			})
			assertThreeStepContract(t, got, `"idx_events_created_at"`, `"public"."events"`, `("created_at")`, "drizzle/out-of-band/0004_events_oob_indexes.sql")
			if strings.Contains(got, `CONCURRENTLY "idx_events_created_at" ON "public"."events"`) ||
				strings.Contains(got, "CONCURRENTLY ON public.events") ||
				strings.Contains(got, `CONCURRENTLY ON "public"."events"`) {
				t.Fatalf("TC-023 vi phạm BR-022 (%s): không được xúi CONCURRENTLY trên bảng cha phân vùng:\n%s", lang, got)
			}
		}
	})

	t.Run("hỗ trợ UNIQUE index, fallback khi thiếu tên index/cột/schema/dir và escape dấu nháy kép", func(t *testing.T) {
		got := BuildThreeStepPartitionIndexHint(PartitionIndexSpec{
			ParentTable: `my"events`, IsUnique: true,
		})
		assertThreeStepContract(t, got, `CREATE UNIQUE INDEX`, `ON ONLY "public"."my""events" (<col>)`, `CREATE UNIQUE INDEX CONCURRENTLY`, "drizzle/out-of-band/<step>_oob_indexes.sql")
		if !strings.Contains(got, `ATTACH PARTITION`) {
			t.Fatalf("thiếu bước ATTACH PARTITION: %s", got)
		}
	})
}

func assertThreeStepContract(t *testing.T, got string, mustContain ...string) {
	t.Helper()
	for _, needle := range mustContain {
		if !strings.Contains(got, needle) {
			t.Errorf("gợi ý 3 bước thiếu %q:\n%s", needle, got)
		}
	}
	if !strings.Contains(got, "ON ONLY") || !strings.Contains(got, "CONCURRENTLY") || !strings.Contains(got, "ATTACH PARTITION") {
		t.Errorf("gợi ý phải đủ 3 bước ON ONLY -> CONCURRENTLY -> ATTACH PARTITION:\n%s", got)
	}
}
