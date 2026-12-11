package report

import (
	"encoding/json"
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
		if !strings.Contains(en, "exit=3 policy=") || !strings.Contains(en, "fix: ") {
			t.Fatalf("bản en không đúng định dạng: %s", en)
		}
		if !strings.Contains(vi, "mã thoát=3 chính sách=") || !strings.Contains(vi, "chưa hoàn tất:") || !strings.Contains(vi, "gợi ý sửa:") {
			t.Fatalf("bản vi chưa chuyển sang Tiếng Việt: %s", vi)
		}
	})
}
