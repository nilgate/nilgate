package presentation

import (
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
	"github.com/nilgate/nilgate/internal/report"
)

func TestMapDriftOutput_BilingualFindingsCoverageGapsAndIncomplete(t *testing.T) {
	t.Run("ánh xạ DriftItem sang NG-DB-DRZ-003 song ngữ en/vi, CoverageGap outOfModel và Incomplete an toàn", func(t *testing.T) {
		out := application.VerifyDriftOutput{
			Findings: []application.StepDriftFinding{{
				StepTag: "0001_users", MainSQLFile: "drizzle/0001_users.sql", SnapshotFile: "drizzle/meta/0001_snapshot.json",
				Item: domain.DriftItem{
					Kind: domain.DriftColumnMismatch, Schema: "public", Table: "users", ObjectName: "phone",
					Attribute: "not_null", ExpectedMeta: "true", ActualMeta: "false",
					SuggestedDDL: `ALTER TABLE "public"."users" ALTER COLUMN "phone" SET NOT NULL;`,
				},
			}},
			CoverageGaps: []domain.DomainCoverageGap{{
				Category: domain.CoverageGapCategoryOutOfModel, File: "drizzle/0001_users.sql", Line: 12, Construct: "trigger",
			}},
		}

		resEN := MapDriftOutput("en", out)
		if resEN.Incomplete || len(resEN.Findings) != 1 || len(resEN.CoverageGaps) != 1 {
			t.Fatalf("MapDriftOutput EN sai số lượng: %+v", resEN)
		}
		f := resEN.Findings[0]
		if f.RuleID != RuleIDNetStateDrift || f.Group != "db" || f.Severity != report.SeverityError || f.DocsURL != DocsURLNetStateDrift {
			t.Fatalf("metadata Finding NG-DB-DRZ-003 sai: %+v", f)
		}
		if f.TargetObject == nil || f.TargetObject.Schema != "public" || f.TargetObject.Table != "users" || !strings.Contains(f.SafeFixHint, "SET NOT NULL") {
			t.Fatalf("TargetObject hoặc SafeFixHint sai: %+v", f)
		}
		g := resEN.CoverageGaps[0]
		if g.Category != "outOfModel" || g.RuleID != RuleIDNetStateDrift || g.Construct != "trigger" || g.Location.StartLine != 12 || g.Detail == "" {
			t.Fatalf("CoverageGap ánh xạ sai: %+v", g)
		}

		resVI := MapDriftOutput("vi", out)
		if len(resVI.Findings) != 1 || resVI.Findings[0].Message == resEN.Findings[0].Message {
			t.Fatalf("thông điệp tiếng Việt phải khác tiếng Anh: vi=%q en=%q", resVI.Findings[0].Message, resEN.Findings[0].Message)
		}

		incOut := application.VerifyDriftOutput{
			Incomplete:    true,
			DynamicIssues: []domain.DynamicStatementDiagnostic{{File: "drizzle/0002.sql", Line: 4, Construct: "do_block"}},
		}
		resInc := MapDriftOutput("en", incOut)
		if !resInc.Incomplete || !strings.Contains(resInc.IncompleteReason, "do_block") {
			t.Fatalf("Lớp U phải trả Incomplete=true kèm lý do an toàn: %+v", resInc)
		}
	})
}

func TestMapDriftOutput_ParseSnapshotApplyFailuresBilingual(t *testing.T) {
	t.Run("ánh xạ đầy đủ ParseFailures, SnapshotFailures, ApplyFailures và fallback IncompleteReason cho en/vi", func(t *testing.T) {
		out := application.VerifyDriftOutput{
			Incomplete:       true,
			DynamicIssues:    []domain.DynamicStatementDiagnostic{{File: "a.sql", Line: 2, Construct: "do_block"}},
			ParseFailures:    []application.SQLParseFailure{{File: "a.sql", Line: 3, Column: 1, Category: "syntax_error"}},
			SnapshotFailures: []application.SnapshotLoadFailure{{Kind: "snapshot_invalid_json", File: "snap.json"}},
			ApplyFailures:    []application.ApplyFailureRecord{{File: "a.sql", Line: 4, Kind: domain.ErrTableNotFound}},
		}
		for _, lang := range []string{"en", "vi"} {
			res := MapDriftOutput(lang, out)
			if !res.Incomplete || len(res.Findings) != 2 || res.IncompleteReason == "" {
				t.Fatalf("MapDriftOutput(%s) sai: %+v", lang, res)
			}
			emptyInc := MapDriftOutput(lang, application.VerifyDriftOutput{Incomplete: true})
			if !emptyInc.Incomplete || emptyInc.IncompleteReason == "" {
				t.Fatalf("fallback IncompleteReason(%s) không được rỗng", lang)
			}
		}
	})
}
