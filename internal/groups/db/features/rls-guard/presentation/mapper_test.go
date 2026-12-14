package presentation

import (
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/domain"
	"github.com/nilgate/nilgate/internal/report"
)

func TestMapRLSOutput_BilingualAndAllRules(t *testing.T) {
	out := sampleAllRLSViolationsOutput()
	for _, lang := range []string{"en", "vi"} {
		mapped := MapRLSOutput(lang, out)
		if mapped.Incomplete || len(mapped.Findings) != 4 {
			t.Fatalf("lang=%s: kỳ vọng 4 findings không incomplete, nhận %+v", lang, mapped)
		}
		if mapped.Findings[0].Severity != report.SeverityError || mapped.Findings[0].DocsURL != "https://nilgate.ap.vn/docs/rules/ng-db-rls-001" {
			t.Fatalf("lang=%s: Finding RLS-001 không khớp: %+v", lang, mapped.Findings[0])
		}
		if mapped.Findings[1].Severity != report.SeverityError || mapped.Findings[1].DocsURL != "https://nilgate.ap.vn/docs/rules/ng-db-rls-002" {
			t.Fatalf("lang=%s: Finding RLS-002 error không khớp: %+v", lang, mapped.Findings[1])
		}
		if mapped.Findings[2].Severity != report.SeverityInfo || mapped.Findings[2].TargetObject == nil || mapped.Findings[2].TargetObject.Table != "posts" {
			t.Fatalf("lang=%s: Finding RLS-002 info không khớp: %+v", lang, mapped.Findings[2])
		}
		if mapped.Findings[3].Severity != report.SeverityWarning || mapped.Findings[3].DocsURL != "https://nilgate.ap.vn/docs/rules/ng-db-rls-003" || !strings.Contains(mapped.Findings[3].Message, "INSERT") {
			t.Fatalf("lang=%s: Finding RLS-003 không khớp: %+v", lang, mapped.Findings[3])
		}
		for _, f := range mapped.Findings {
			if f.Group != "db" || f.Message == "" || f.SafeFixHint == "" {
				t.Fatalf("lang=%s: Finding thiếu thông điệp/gợi ý sửa: %+v", lang, f)
			}
		}
	}
}

func sampleAllRLSViolationsOutput() application.EvaluateRLSOutput {
	return application.EvaluateRLSOutput{
		Enabled:          true,
		ActivationReason: "supabase_config",
		Violations: []domain.RLSViolation{
			{RuleID: domain.RuleIDTableMissingRLS, Severity: domain.SeverityError, Schema: "public", Table: "invoices", Span: domain.SourceSpan{File: "drizzle/0001.sql", StartLine: 4, EndLine: 4, Column: 1}},
			{RuleID: domain.RuleIDPermissiveAlwaysTrue, Severity: domain.SeverityError, Schema: "public", Table: "orders", PolicyName: "open_all", Command: domain.CmdAll, Span: domain.SourceSpan{File: "drizzle/0001.sql", StartLine: 9, EndLine: 9, Column: 1}},
			{RuleID: domain.RuleIDPermissiveAlwaysTrue, Severity: domain.SeverityInfo, Schema: "public", Table: "posts", PolicyName: "read_public", Command: domain.CmdSelect, Span: domain.SourceSpan{File: "drizzle/0001.sql", StartLine: 15, EndLine: 15, Column: 1}},
			{RuleID: domain.RuleIDAllPoliciesDropped, Severity: domain.SeverityWarning, Schema: "public", Table: "profiles", LostCommands: []domain.PolicyCommand{domain.CmdInsert, domain.CmdDelete}, Span: domain.SourceSpan{File: "drizzle/0001.sql", StartLine: 21, EndLine: 21, Column: 1}},
		},
	}
}

func TestMapRLSOutput_Incomplete(t *testing.T) {
	mapped := MapRLSOutput("vi", application.EvaluateRLSOutput{
		Incomplete:       true,
		IncompleteReason: "NG-DB-PARSE-001: unable to parse SQL",
	})
	if !mapped.Incomplete || mapped.IncompleteReason == "" || len(mapped.Findings) != 0 {
		t.Fatalf("kỳ vọng bảo toàn cờ Incomplete và 0 findings, nhận %+v", mapped)
	}
}
