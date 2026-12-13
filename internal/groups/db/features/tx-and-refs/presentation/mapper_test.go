package presentation

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/domain"
	"github.com/nilgate/nilgate/internal/pgparse"
	"github.com/nilgate/nilgate/internal/report"
)

func TestMapTxRefsOutput_BilingualDRZ002AndDRZ005(t *testing.T) {
	out := application.CheckTxRefsOutput{
		OutOfBandDir: "drizzle/out-of-band",
		TxViolations: []application.TxFileViolation{
			{
				StepTag: "0003_idx",
				Violation: domain.TxViolation{
					Kind: domain.TxViolationPartitionedConcurrently, File: "drizzle/0003_idx.sql", Line: 2, Column: 1,
					Schema: "public", Table: "events", ObjectName: "idx_events_ts", Columns: []string{"ts"},
					IsPartitionedTarget: true, InTransaction: true,
				},
			},
		},
		RunnerTxClosedNotes: []domain.RunnerTxClosedNote{{File: "drizzle/0003_idx.sql", Line: 1}},
		StaleRefResult: domain.StaleRefEvalResult{
			Violations: []domain.StaleRefViolation{
				{
					Source: domain.StaleSourceTypeScript, ChangeKind: domain.NetDropColumn,
					File: "src/auth/sessionsRepo.ts", Line: 14, Column: 9,
					Schema: "public", OldTable: "sessions", OldColumn: "legacy_token",
					ReferencingObject: "sessions.legacyToken", NeedsExpandContract: true,
				},
			},
			RollingDeployAdvisories: []domain.RollingDeployAdvisory{
				{
					ChangeKind: domain.NetDropColumn, File: "drizzle/0004_drop.sql", Line: 3, Column: 1,
					Schema: "public", OldTable: "orders", OldColumn: "coupon_code",
				},
			},
			DynamicRefGaps: []domain.DomainDynamicRefGap{
				{Category: "dynamicQueryRef", File: "src/orders/repo.ts", Line: 19, Column: 5, Construct: "sql.raw", Table: "orders"},
			},
		},
	}

	t.Run("ánh xạ song ngữ en/vi đủ NG-DB-DRZ-002, NG-DB-DRZ-005 (error & warning), dynamicQueryRef và manualTxControl", func(t *testing.T) {
		for _, lang := range []string{"en", "vi"} {
			got := MapTxRefsOutput(lang, out)
			if got.Incomplete || len(got.Findings) != 3 || len(got.CoverageGaps) != 2 {
				t.Fatalf("(%s) số lượng Finding/CoverageGap sai: %+v", lang, got)
			}
			f0, f1, f2 := got.Findings[0], got.Findings[1], got.Findings[2]
			if f0.RuleID != RuleIDTxSafety || f0.DocsURL != DocsURLTxSafety || !strings.Contains(f0.SafeFixHint, "ON ONLY") {
				t.Fatalf("(%s) NG-DB-DRZ-002 sai: %+v", lang, f0)
			}
			if f1.RuleID != RuleIDStaleRef || f1.Severity != report.SeverityError || f1.Location.File != "src/auth/sessionsRepo.ts" || f1.Location.StartLine != 14 {
				t.Fatalf("(%s) NG-DB-DRZ-005 TS error sai: %+v", lang, f1)
			}
			if f2.RuleID != RuleIDStaleRef || f2.Severity != report.SeverityWarning || f2.Location.File != "drizzle/0004_drop.sql" {
				t.Fatalf("(%s) NG-DB-DRZ-005 rolling deploy warning sai: %+v", lang, f2)
			}
			if got.CoverageGaps[0].Category != "manualTxControl" || got.CoverageGaps[1].Category != "dynamicQueryRef" {
				t.Fatalf("(%s) CoverageGaps sai: %+v", lang, got.CoverageGaps)
			}
		}
	})
}

func TestMapTxRefsOutput_ParseFailureAndIncomplete(t *testing.T) {
	t.Run("ParseFailures và IncompleteReasons bật Incomplete=true với NG-DB-PARSE-001", func(t *testing.T) {
		in := application.CheckTxRefsOutput{
			ParseFailures:     []application.SQLParseFailure{{File: "bad.sql", Line: 4, Column: 2, Category: "syntax_error"}},
			Incomplete:        true,
			IncompleteReasons: []string{"ts scan failed"},
		}
		got := MapTxRefsOutput("vi", in)
		if !got.Incomplete || len(got.Findings) != 1 || got.Findings[0].RuleID != pgparse.RuleIDParseError || got.IncompleteReason == "" {
			t.Fatalf("ánh xạ ParseFailure/Incomplete sai: %+v", got)
		}
		if strings.Contains(fmt.Sprintf("%+v", got), "SELECT") {
			t.Fatalf("không được chứa SQL thô trong đầu ra presentation")
		}
	})
}
