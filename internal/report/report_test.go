package report

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/redact"
)

func TestOutputEncoderNeutralizesInjections(t *testing.T) {
	malicious := "\x1b[31mRED\x1b[0m <script>alert(1)</script> [click](https://evil.test) `code` | col\n-->"
	escaped := EscapeMarkdown(malicious)

	for _, forbidden := range []string{"\x1b", "<script>", "-->", "[click]", "`code`", "\n"} {
		if strings.Contains(escaped, forbidden) {
			t.Fatalf("EscapeMarkdown failed to neutralize %q in %q", forbidden, escaped)
		}
	}
}

func TestRenderSARIFExitCodeMappings(t *testing.T) {
	cases := []struct {
		name     string
		exitCode int
		wantOK   bool
		wantKey  string
	}{
		{"pass", exitcode.Pass, true, ""},
		{"fail", exitcode.Fail, true, `"level": "error"`},
		{"tool error", exitcode.ToolError, false, `"toolConfigurationNotifications"`},
		{"incomplete", exitcode.Incomplete, false, `"toolExecutionNotifications"`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := &EvidenceReport{
				SchemaVersion:    SchemaVersion,
				ToolVersion:      "0.1.0",
				ExitCode:         tc.exitCode,
				IncompleteReason: "sample reason",
				Findings: []Finding{
					{
						RuleID:   "NG-TEST-001",
						Severity: SeverityError,
						Mode:     "blocking",
						Location: Location{File: "drizzle/0001.sql", StartLine: 1},
						Message:  "sample finding",
					},
				},
				Redaction: redact.Summary{PolicyVersion: redact.PolicyVersion, CanaryPassed: true},
			}
			raw, err := RenderSARIF(rep)
			if err != nil {
				t.Fatalf("RenderSARIF failed: %v", err)
			}
			var parsed map[string]any
			if err := json.Unmarshal(raw, &parsed); err != nil {
				t.Fatalf("invalid SARIF JSON: %v", err)
			}
			if tc.wantKey != "" && !strings.Contains(string(raw), tc.wantKey) {
				t.Fatalf("expected %s in SARIF:\n%s", tc.wantKey, string(raw))
			}
			runs := parsed["runs"].([]any)
			inv := runs[0].(map[string]any)["invocations"].([]any)[0].(map[string]any)
			if inv["executionSuccessful"].(bool) != tc.wantOK {
				t.Fatalf("executionSuccessful=%v, want %v", inv["executionSuccessful"], tc.wantOK)
			}
		})
	}
}

func TestRenderMarkdownMarkerAndBilingual(t *testing.T) {
	rep := &EvidenceReport{
		Status:       StatusFail,
		ExitCode:     exitcode.Fail,
		PolicyDigest: "sha256:abc",
		PolicySource: "git:main",
		Findings: []Finding{
			{
				RuleID:   "NG-TEST-001",
				Mode:     "blocking",
				Location: Location{File: "migrations/001.sql", StartLine: 4},
				Message:  "Bad <img src=x onerror=alert(1)>",
			},
		},
	}
	en := RenderMarkdown(rep, "en", "packages/api")
	if !strings.HasPrefix(en, "<!-- nilgate-report:id=") {
		t.Fatalf("missing monorepo marker: %s", en)
	}
	if strings.Contains(en, "<img") {
		t.Fatalf("HTML injection not escaped in PR comment: %s", en)
	}
	vi := RenderMarkdown(rep, "vi", "packages/api")
	if !strings.Contains(vi, "Báo cáo kiểm chứng") {
		t.Fatalf("expected Vietnamese heading in --lang vi: %s", vi)
	}
}

func TestRenderTextBilingual(t *testing.T) {
	t.Run("RenderText phân tách bản dịch en và vi rõ ràng", func(t *testing.T) {
		rep := &EvidenceReport{
			Status:           StatusIncomplete,
			ExitCode:         exitcode.Incomplete,
			PolicyDigest:     "sha256:abc",
			PolicySource:     "git:deadbeef",
			IncompleteReason: "missing plugin",
			Findings: []Finding{
				{
					RuleID:      "NG-CORE-POL-001",
					Mode:        "advisory",
					Location:    Location{File: "nilgate.yaml"},
					Message:     "chi tiết",
					SafeFixHint: "hoàn tác",
				},
			},
		}
		en := RenderText(rep, "en")
		vi := RenderText(rep, "vi")
		if !strings.Contains(en, "exit=3") || !strings.Contains(en, "policy: ") || !strings.Contains(en, "fix:    ") {
			t.Fatalf("bản en không đúng định dạng rustc: %s", en)
		}
		if !strings.Contains(vi, "mã thoát=3") || !strings.Contains(vi, "chính sách: ") || !strings.Contains(vi, "chưa hoàn tất:") || !strings.Contains(vi, "fix:    ") {
			t.Fatalf("bản vi chưa chuyển sang Tiếng Việt chuẩn rustc: %s", vi)
		}
	})
}

func TestTC008SinkEncodingAllFourFormats(t *testing.T) {
	t.Run("TC-008: cắt sạch OSC chưa đóng và BiDi trên text, thoát @mention và javascript trên markdown, JSON/SARIF hợp lệ", func(t *testing.T) {
		rep := &EvidenceReport{
			SchemaVersion: SchemaVersion,
			ToolVersion:   "0.2.0",
			Status:        StatusFail,
			ExitCode:      exitcode.Fail,
			PolicyDigest:  "sha256:abc",
			PolicySource:  "git:deadbeef",
			Findings: []Finding{
				{
					RuleID:            "NG-DB-DRZ-002",
					Mode:              "blocking",
					Severity:          SeverityError,
					Suppressed:        true,
					SuppressionReason: "@admin [x](javascript:alert(1)) \x1b]52;c;YWJj\u202e",
					Location:          Location{File: "drizzle/0001.sql", StartLine: 4},
					Message:           "Table \x1b]52;c;cGF5bG9hZA== \u202e @security-team [click](javascript:alert(1))",
					SafeFixHint:       "Use safe DDL",
				},
			},
			Redaction: redact.Summary{PolicyVersion: redact.PolicyVersion, CanaryPassed: true},
		}

		txt := RenderText(rep, "en")
		for _, bad := range []string{"\x1b", "52;c;", "cGF5bG9hZA==", "\u202e"} {
			if strings.Contains(txt, bad) {
				t.Fatalf("RenderText còn sót mã điều khiển %q trong: %q", bad, txt)
			}
		}

		md := RenderMarkdown(rep, "en", "db")
		for _, bad := range []string{"@admin", "@security-team", "javascript:", "\x1b", "\u202e", "[click]("} {
			if strings.Contains(strings.ToLower(md), strings.ToLower(bad)) {
				t.Fatalf("RenderMarkdown chưa vô hiệu hóa %q trong: %s", bad, md)
			}
		}

		sarifBytes, err := RenderSARIF(rep)
		if err != nil {
			t.Fatalf("RenderSARIF thất bại: %v", err)
		}
		var sarifObj map[string]any
		if err := json.Unmarshal(sarifBytes, &sarifObj); err != nil {
			t.Fatalf("SARIF không phải JSON hợp lệ: %v", err)
		}
		if strings.Contains(string(sarifBytes), "52;c;") || strings.Contains(string(sarifBytes), "\u202e") {
			t.Fatalf("SARIF còn sót chuỗi OSC/BiDi: %s", string(sarifBytes))
		}

		jsonBytes, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("json.Marshal thất bại: %v", err)
		}
		var jsonObj map[string]any
		if err := json.Unmarshal(jsonBytes, &jsonObj); err != nil {
			t.Fatalf("JSON không hợp lệ: %v", err)
		}
	})
}

func TestTC007ZeroLeakAllFourFormats(t *testing.T) {
	t.Run("TC-007: lỗi cú pháp chứa CCCD, SĐT NFD, email và DSN trả 0 byte nhạy cảm trên cả 4 định dạng", func(t *testing.T) {
		red := redact.New()
		rawErr := errors.New("syntax error at or near \"079099123456\" SĐT 0\u0301912345678 user@corp.vn postgresql://u:p@h/db\nDETAIL: secret")
		safeMsg := redact.SanitizeParseError("libpg_query", rawErr, 5, 14, "42601")
		rep := &EvidenceReport{
			SchemaVersion:    SchemaVersion,
			ToolVersion:      "0.2.0",
			Status:           StatusIncomplete,
			ExitCode:         exitcode.Incomplete,
			PolicyDigest:     "sha256:abc",
			PolicySource:     "git:deadbeef",
			IncompleteReason: red.Text(safeMsg),
			Findings: []Finding{
				{
					RuleID:   "NG-DB-PARSE-001",
					Mode:     "advisory",
					Severity: SeverityError,
					Location: Location{File: "drizzle/0009.sql", StartLine: 5, Column: 14},
					Message:  red.Text(safeMsg),
				},
			},
			Redaction: red.Summary(),
		}
		jsonOut, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("json.Marshal thất bại: %v", err)
		}
		sarifOut, err := RenderSARIF(rep)
		if err != nil {
			t.Fatalf("RenderSARIF thất bại: %v", err)
		}
		outputs := map[string]string{
			"text":     RenderText(rep, "en"),
			"markdown": RenderMarkdown(rep, "en", "db"),
			"json":     string(jsonOut),
			"sarif":    string(sarifOut),
		}
		for fmtName, body := range outputs {
			for _, secret := range []string{"079099123456", "912345678", "user@corp.vn", "postgresql://", "u:p@h", "DETAIL:"} {
				if strings.Contains(body, secret) {
					t.Fatalf("định dạng %s rò rỉ %q: %s", fmtName, secret, body)
				}
			}
		}
	})
}
