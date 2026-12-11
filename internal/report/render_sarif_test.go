package report_test

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/redact"
	"github.com/nilgate/nilgate/internal/report"
)

func loadOfficialSARIFSchema(t *testing.T) *sarifSchemaDoc {
	t.Helper()
	doc, err := parseSARIFSchema(filepath.Join("testdata", "sarif-schema-2.1.0.json"))
	if err != nil {
		t.Fatalf("nạp schema SARIF 2.1.0 thất bại: %v", err)
	}
	return doc
}

func TestRenderSARIFOfficialSchemaAllScenarios(t *testing.T) {
	schema := loadOfficialSARIFSchema(t)

	t.Run("khớp 100% OASIS SARIF 2.1.0 trên 5 kịch bản PASS/FAIL/ToolError/INCOMPLETE/nil", func(t *testing.T) {
		scenarios := []struct {
			name string
			rep  *report.EvidenceReport
		}{
			{"pass empty", &report.EvidenceReport{
				SchemaVersion: report.SchemaVersion, ToolVersion: "0.2.0", Status: report.StatusPass,
				ExitCode: exitcode.Pass, PolicySource: "git:main", PolicyDigest: "sha256:abc", EffectiveLang: "en",
			}},
			{"fail rich targetObject & suppressionState", buildRichSARIFFailReport()},
			{"tool error", &report.EvidenceReport{
				SchemaVersion: report.SchemaVersion, ToolVersion: "0.2.0", Status: report.StatusIncomplete,
				ExitCode: exitcode.ToolError, IncompleteReason: "invalid policy schema",
			}},
			{"incomplete", &report.EvidenceReport{
				SchemaVersion: report.SchemaVersion, ToolVersion: "0.2.0", Status: report.StatusIncomplete,
				ExitCode: exitcode.Incomplete, IncompleteReason: "parse syntax error",
			}},
			{"nil report safe fallback", nil},
		}
		for _, sc := range scenarios {
			t.Run(sc.name, func(t *testing.T) {
				raw, err := report.RenderSARIF(sc.rep)
				if err != nil {
					t.Fatalf("RenderSARIF thất bại: %v", err)
				}
				if err := schema.validateJSON(raw); err != nil {
					t.Fatalf("SARIF không đạt chuẩn OASIS 2.1.0 (%s): %v\n%s", sc.name, err, string(raw))
				}
			})
		}
	})
}

func TestRenderSARIFIncludesTargetObjectSuppressionStateAndUniqueRules(t *testing.T) {
	schema := loadOfficialSARIFSchema(t)
	raw, err := report.RenderSARIF(buildRichSARIFFailReport())
	if err != nil {
		t.Fatalf("RenderSARIF thất bại: %v", err)
	}
	if err := schema.validateJSON(raw); err != nil {
		t.Fatalf("SARIF không đạt chuẩn OASIS 2.1.0: %v\n%s", err, string(raw))
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	run := parsed["runs"].([]any)[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	rules, ok := driver["rules"].([]any)
	if !ok || len(rules) != 2 {
		t.Fatalf("driver.rules phải có đúng 2 quy tắc duy nhất (uniqueItems), nhận %#v", driver["rules"])
	}
	runProps, ok := run["properties"].(map[string]any)
	if !ok || runProps["policyDigest"] != "sha256:4c91e0a8b21f" || runProps["coverageGaps"] == nil || runProps["newSuppressions"] == nil {
		t.Fatalf("run.properties thiếu metadata/coverageGaps/newSuppressions: %#v", run["properties"])
	}

	results := run["results"].([]any)
	assertPendingBlockingSARIFResult(t, results[0].(map[string]any))
	assertAcceptedSuppressedSARIFResult(t, results[1].(map[string]any))
}

func assertPendingBlockingSARIFResult(t *testing.T, res map[string]any) {
	t.Helper()
	if res["level"] != "error" {
		t.Fatalf("finding blocking có suppression pending vẫn phải là level=error, nhận %v", res["level"])
	}
	props, ok := res["properties"].(map[string]any)
	if !ok || props["suppressionState"] != "pending" || props["mode"] != "blocking" {
		t.Fatalf("result.properties thiếu suppressionState=pending hoặc mode=blocking: %#v", res["properties"])
	}
	targetObj, ok := props["targetObject"].(map[string]any)
	if !ok || targetObj["schema"] != "public" || targetObj["table"] != "users" || targetObj["operation"] != "ALTER_TABLE" {
		t.Fatalf("result.properties.targetObject sai: %#v", props["targetObject"])
	}
	locs := res["locations"].([]any)
	loc0 := locs[0].(map[string]any)
	logLocs, ok := loc0["logicalLocations"].([]any)
	if !ok || len(logLocs) != 1 || logLocs[0].(map[string]any)["fullyQualifiedName"] != "public.users" {
		t.Fatalf("locations[0].logicalLocations thiếu public.users: %#v", loc0["logicalLocations"])
	}
	uri := loc0["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)["uri"].(string)
	if strings.Contains(uri, " ") || !strings.HasPrefix(uri, "drizzle/0012%20") {
		t.Fatalf("URI tệp UTF-8 có khoảng trắng phải được mã hóa RFC 3986: %q", uri)
	}
	sups, ok := res["suppressions"].([]any)
	if !ok || len(sups) != 1 || sups[0].(map[string]any)["status"] != "underReview" {
		t.Fatalf("suppression pending phải ánh xạ sang status=underReview: %#v", res["suppressions"])
	}
}

func assertAcceptedSuppressedSARIFResult(t *testing.T, res map[string]any) {
	t.Helper()
	if res["level"] != "warning" {
		t.Fatalf("finding đã suppressed phải hạ về level=warning, nhận %v", res["level"])
	}
	sups, ok := res["suppressions"].([]any)
	if !ok || len(sups) != 1 || sups[0].(map[string]any)["status"] != "accepted" {
		t.Fatalf("finding đã suppressed phải có status=accepted: %#v", res["suppressions"])
	}
}

func TestRenderSARIFSchemaValidatorNegativeCases(t *testing.T) {
	schema := loadOfficialSARIFSchema(t)
	baseRaw, err := report.RenderSARIF(buildRichSARIFFailReport())
	if err != nil {
		t.Fatalf("RenderSARIF thất bại: %v", err)
	}

	mutators := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"top-level targetObject outside propertyBag", func(doc map[string]any) {
			res := doc["runs"].([]any)[0].(map[string]any)["results"].([]any)[0].(map[string]any)
			res["targetObject"] = map[string]any{"table": "users"}
		}},
		{"region startLine zero violates minimum 1", func(doc map[string]any) {
			loc := doc["runs"].([]any)[0].(map[string]any)["results"].([]any)[0].(map[string]any)["locations"].([]any)[0].(map[string]any)
			loc["physicalLocation"].(map[string]any)["region"].(map[string]any)["startLine"] = 0
		}},
		{"invalid suppression status enum", func(doc map[string]any) {
			res := doc["runs"].([]any)[0].(map[string]any)["results"].([]any)[0].(map[string]any)
			res["suppressions"] = []any{map[string]any{"kind": "inSource", "status": "invalid_status"}}
		}},
		{"duplicate driver rules violates uniqueItems", func(doc map[string]any) {
			drv := doc["runs"].([]any)[0].(map[string]any)["tool"].(map[string]any)["driver"].(map[string]any)
			drv["rules"] = []any{map[string]any{"id": "NG-1"}, map[string]any{"id": "NG-1"}}
		}},
		{"raw space in artifactLocation uri violates uri-reference", func(doc map[string]any) {
			loc := doc["runs"].([]any)[0].(map[string]any)["results"].([]any)[0].(map[string]any)["locations"].([]any)[0].(map[string]any)
			loc["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)["uri"] = "drizzle/0012 bad name.sql"
		}},
	}
	for _, tc := range mutators {
		t.Run(tc.name, func(t *testing.T) {
			var cloned map[string]any
			if err := json.Unmarshal(baseRaw, &cloned); err != nil {
				t.Fatalf("unmarshal base: %v", err)
			}
			tc.mutate(cloned)
			badRaw, _ := json.Marshal(cloned)
			if err := schema.validateJSON(badRaw); err == nil {
				t.Fatalf("validator phải từ chối ca lỗi %q nhưng lại cho qua!", tc.name)
			}
		})
	}
}

func TestRenderSARIFTC008InjectionAndSanitization(t *testing.T) {
	schema := loadOfficialSARIFSchema(t)
	rep := &report.EvidenceReport{
		SchemaVersion: report.SchemaVersion, ToolVersion: "0.2.0\x1b]52;c;YWJj", Status: report.StatusFail, ExitCode: exitcode.Fail,
		PolicyDigest: "sha256:abc", PolicySource: "git:main\u202e",
		Findings: []report.Finding{{
			RuleID: "NG-DB-DRZ-003", Group: "db", Severity: report.SeverityError, Mode: "blocking",
			SuppressionState: "pending", SuppressionReason: "ok \x1b]52;c;YWJj\u202e",
			Location:     report.Location{File: "drizzle/0001.sql", StartLine: 4, Column: 1},
			TargetObject: &report.TargetObject{Schema: "public\u202e", Table: "users\x1b]52;c;YWJj", Operation: "ALTER_TABLE"},
			Message:      "Unsafe DDL \x1b]52;c;YWJj\u202e",
			DocsURL:      "javascript:alert(1)",
		}},
		CoverageGaps:    []report.CoverageGap{{Category: "outOfModel", RuleID: "NG-DB-DRZ-003", Construct: "TRIGGER\u202e", Detail: "x\x1b]52;c;YWJj"}},
		NewSuppressions: []report.NewSuppression{{RuleID: "NG-DB-DRZ-003", State: "pending", Reason: "r\x1b]52;c;YWJj\u202e"}},
	}
	raw, err := report.RenderSARIF(rep)
	if err != nil {
		t.Fatalf("RenderSARIF thất bại: %v", err)
	}
	if err := schema.validateJSON(raw); err != nil {
		t.Fatalf("SARIF sau khi làm sạch vẫn phải đạt chuẩn 2.1.0: %v\n%s", err, string(raw))
	}
	body := string(raw)
	for _, bad := range []string{"52;c;", "\u202e", "javascript:", "helpUri", "docsUrl"} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(bad)) {
			t.Fatalf("TC-008: SARIF rò rỉ chuỗi nguy hiểm %q:\n%s", bad, body)
		}
	}
}

func buildRichSARIFFailReport() *report.EvidenceReport {
	return &report.EvidenceReport{
		SchemaVersion: report.SchemaVersion, RunID: "run-001", ToolVersion: "0.2.0",
		Status: report.StatusFail, ExitCode: exitcode.Fail, EffectiveLang: "vi",
		PolicySource: "git:9f8e7d6c5b4a", PolicyDigest: "sha256:4c91e0a8b21f",
		Findings: []report.Finding{
			{
				RuleID: "NG-DB-DRZ-003", Group: "db", Severity: report.SeverityError, Mode: "blocking",
				SuppressionState: "pending", SuppressionReason: "backfill pending review",
				Location:       report.Location{File: "drizzle/0012 người dùng.sql", StartLine: 4, EndLine: 6, Column: 1},
				TargetObject:   &report.TargetObject{Schema: "public", Table: "users", Operation: "ALTER_TABLE"},
				Message:        "Column public.users.phone mismatch",
				ImpactEstimate: "Runtime schema mismatch",
				SafeFixHint:    "Add ALTER COLUMN SET NOT NULL",
				DocsURL:        "https://nilgate.ap.vn/docs/rules/ng-db-drz-003",
			},
			{
				RuleID: "NG-DB-DRZ-003", Group: "db", Severity: report.SeverityWarning, Mode: "blocking",
				Suppressed: true, SuppressionState: "approved", SuppressionReason: "approved legacy migration",
				Location: report.Location{File: "drizzle/0001_init.sql", StartLine: 2},
				Message:  "Approved historical drift",
				DocsURL:  "https://nilgate.ap.vn/docs/rules/ng-db-drz-003",
			},
			{
				RuleID: "NG-DB-DRZ-001", Group: "db", Severity: report.SeverityError, Mode: "blocking",
				TargetObject: &report.TargetObject{Operation: "split_head"},
				Message:      "Split-head detected without physical file",
				DocsURL:      "https://nilgate.ap.vn/docs/rules/ng-db-drz-001",
			},
		},
		CoverageGaps:    []report.CoverageGap{{Category: "outOfModel", RuleID: "NG-DB-DRZ-003", Location: report.Location{File: "drizzle/0012.sql", StartLine: 10}, Construct: "CREATE_TRIGGER", Detail: "manual review"}},
		NewSuppressions: []report.NewSuppression{{RuleID: "NG-DB-DRZ-003", Location: report.Location{File: "drizzle/0012.sql", StartLine: 3}, State: "pending", Reason: "backfill pending review"}},
		Redaction:       redact.Summary{PolicyVersion: redact.PolicyVersion, CanaryPassed: true},
	}
}
