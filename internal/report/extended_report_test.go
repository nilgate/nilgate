package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/redact"
)

func TestEvidenceReportIncludesCoverageGapsAndNewSuppressionsKeys(t *testing.T) {
	t.Run("JSON EvidenceReport 0.1.0 giữ tương thích ngược và round-trip đủ các trường mở rộng", func(t *testing.T) {
		rep := &EvidenceReport{
			SchemaVersion: SchemaVersion, ToolVersion: "0.2.0", Status: StatusFail, ExitCode: exitcode.Fail,
			PolicyDigest: "sha256:abc", PolicySource: "git:deadbeef",
			Findings: []Finding{{
				RuleID: "NG-DB-DRZ-003", Group: "db", Severity: SeverityError, Mode: "blocking", SuppressionState: "pending",
				Location:     Location{File: "drizzle/0041_users.sql", StartLine: 4},
				TargetObject: &TargetObject{Schema: "public", Table: "users", Operation: "ALTER_TABLE"},
				Message:      "Column drift detected",
			}},
			CoverageGaps: []CoverageGap{{
				Category: "outOfModel", RuleID: "NG-DB-DRZ-003",
				Location:  Location{File: "drizzle/0041_users.sql", StartLine: 12},
				Construct: "CREATE_TRIGGER", Detail: "Custom trigger excluded from projection M",
			}},
			NewSuppressions: []NewSuppression{{
				RuleID: "NG-DB-DRZ-003", Location: Location{File: "drizzle/0041_users.sql", StartLine: 3},
				Reason: "legacy nullable phone backfill", State: "pending", ApprovedBy: "",
			}},
			Redaction: redact.Summary{PolicyVersion: redact.PolicyVersion, CanaryPassed: true},
		}

		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("json.Marshal thất bại: %v", err)
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("json.Unmarshal thất bại: %v", err)
		}
		if obj["schemaVersion"] != "0.1.0" {
			t.Fatalf("schemaVersion phải giữ 0.1.0, nhận %v", obj["schemaVersion"])
		}
		for _, key := range []string{"coverageGaps", "newSuppressions"} {
			if _, ok := obj[key]; !ok {
				t.Fatalf("thiếu trường %s trong EvidenceReport JSON: %s", key, string(raw))
			}
		}

		sarifBytes, err := RenderSARIF(rep)
		if err != nil {
			t.Fatalf("RenderSARIF thất bại: %v", err)
		}
		var sarifObj map[string]any
		if err := json.Unmarshal(sarifBytes, &sarifObj); err != nil || sarifObj["version"] != "2.1.0" {
			t.Fatalf("SARIF 2.1.0 không hợp lệ: err=%v out=%s", err, string(sarifBytes))
		}
	})
}

func TestRenderMarkdownAndTextDetailsForGapsAndSuppressions(t *testing.T) {
	t.Run("RenderMarkdown gói CoverageGaps và NewSuppressions trong details và thoát XSS/mention", func(t *testing.T) {
		rep := &EvidenceReport{
			Status:       StatusPass,
			ExitCode:     exitcode.Pass,
			PolicyDigest: "sha256:abc",
			PolicySource: "git:deadbeef",
			Findings:     []Finding{},
			CoverageGaps: []CoverageGap{{
				Category:  "outOfModel",
				RuleID:    "NG-DB-DRZ-003",
				Location:  Location{File: "drizzle/0041.sql", StartLine: 12},
				Construct: "CREATE_TRIGGER",
				Detail:    "Custom <script>alert(1)</script> \x1b]52;c;YWJj",
			}},
			NewSuppressions: []NewSuppression{{
				RuleID:   "NG-DB-SQK-L01",
				Location: Location{File: "drizzle/00`41.sql", StartLine: 2},
				Reason:   "@admin [click](javascript:alert(1))",
				State:    "pending",
			}},
		}

		mdEN := RenderMarkdown(rep, "en", "db")
		mdVI := RenderMarkdown(rep, "vi", "db")
		if !strings.Contains(mdEN, "<details>") || !strings.Contains(mdEN, "Coverage gaps (1)") || !strings.Contains(mdEN, "New PR suppressions (1)") {
			t.Fatalf("RenderMarkdown en thiếu khối details: %s", mdEN)
		}
		if !strings.Contains(mdEN, "`drizzle/00'41.sql:2`") {
			t.Fatalf("backtick trong tên tệp ô code-span chưa được thay bằng nháy đơn: %s", mdEN)
		}
		if !strings.Contains(mdVI, "Giới hạn phủ (1)") || !strings.Contains(mdVI, "Miễn trừ mới trong PR (1)") {
			t.Fatalf("RenderMarkdown vi thiếu tiêu đề Tiếng Việt: %s", mdVI)
		}
		for _, bad := range []string{"<script>", "@admin", "javascript:", "\x1b", "52;c;"} {
			if strings.Contains(strings.ToLower(mdEN), strings.ToLower(bad)) {
				t.Fatalf("RenderMarkdown details rò rỉ %q: %s", bad, mdEN)
			}
		}

		txtEN := RenderText(rep, "en")
		txtVI := RenderText(rep, "vi")
		if !strings.Contains(txtEN, "[COVERAGE_GAP:outOfModel]") || !strings.Contains(txtEN, "[SUPPRESSION:pending]") {
			t.Fatalf("RenderText en thiếu tóm tắt gaps/suppressions: %s", txtEN)
		}
		if !strings.Contains(txtVI, "[GIỚI HẠN PHỦ:outOfModel]") || !strings.Contains(txtVI, "[MIỄN TRỪ:pending]") || strings.Contains(txtVI, "52;c;") {
			t.Fatalf("RenderText vi sai định dạng hoặc sót ANSI: %s", txtVI)
		}
	})
}
