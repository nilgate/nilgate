package presentation

import (
	"errors"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/domain"
	"github.com/nilgate/nilgate/internal/report"
)

func TestMapLockLinterOutput_BilingualFindingsAndNonDrizzleGap(t *testing.T) {
	r01, _ := domain.LookupSquawkRuleByID("NG-DB-SQK-R01")
	out := application.RunLockLinterOutput{
		Findings: []application.LockLintFinding{
			{Spec: r01, File: "prisma/migrations/0001/migration.sql", StartLine: 3, EndLine: 3, Column: 1, Schema: "public", Table: "users", Operation: "create_index"},
		},
		NonDrizzleProfile: "prisma",
	}

	t.Run("ánh xạ song ngữ en/vi đủ Finding NG-DB-SQK-* và CoverageGap nonDrizzleLayout", func(t *testing.T) {
		for _, lang := range []string{"en", "vi"} {
			got := MapLockLinterOutput(lang, out)
			if got.Incomplete || got.Err != nil || len(got.Findings) != 1 || len(got.CoverageGaps) != 1 {
				t.Fatalf("(%s) kết quả map sai: %+v", lang, got)
			}
			f := got.Findings[0]
			if f.RuleID != "NG-DB-SQK-R01" || f.Severity != report.SeverityWarning || f.DocsURL != r01.DocsURL ||
				f.TargetObject == nil || f.TargetObject.Table != "users" || f.Message == "" || f.SafeFixHint == "" {
				t.Fatalf("(%s) Finding NG-DB-SQK-R01 sai: %+v", lang, f)
			}
			g := got.CoverageGaps[0]
			if g.Category != "nonDrizzleLayout" || !strings.Contains(g.Detail, "NG-DB-DRZ-001") {
				t.Fatalf("(%s) CoverageGap nonDrizzleLayout sai: %+v", lang, g)
			}
		}
	})

	t.Run("truyền nguyên trạng Err và IncompleteReason", func(t *testing.T) {
		errOut := MapLockLinterOutput("en", application.RunLockLinterOutput{Err: errors.New("ERR_SUBTOOL_HASH_MISMATCH")})
		if errOut.Err == nil {
			t.Fatalf("phải giữ nguyên Err")
		}
		incOut := MapLockLinterOutput("vi", application.RunLockLinterOutput{Incomplete: true, IncompleteReason: "squawk binary missing"})
		if !incOut.Incomplete || incOut.IncompleteReason == "" {
			t.Fatalf("phải giữ nguyên Incomplete và IncompleteReason: %+v", incOut)
		}
	})
}
