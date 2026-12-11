package report

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/exitcode"
)

var reStaticSGR = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func TestRenderTextAndMarkdownGoldenFiles(t *testing.T) {
	failRep := buildSyntheticFailReport()
	emptyRep := &EvidenceReport{
		Status:       StatusPass,
		ExitCode:     exitcode.Pass,
		Groups:       []string{"db"},
		PolicySource: "git:9f8e7d6c5b4a",
		PolicyDigest: "sha256:4c91e0a8b21f00112233445566778899",
	}
	over10Rep := buildSyntheticOver10Report(12)

	cases := []struct {
		name   string
		golden string
		got    string
	}{
		{"text fail en (rustc anatomy)", "text_fail_en.golden", RenderText(failRep, "en")},
		{"text fail vi (rustc anatomy)", "text_fail_vi.golden", RenderText(failRep, "vi")},
		{"text pass empty en", "text_pass_empty_en.golden", RenderText(emptyRep, "en")},
		{"markdown fail en", "md_fail_en.golden", RenderMarkdown(failRep, "en", "db")},
		{"markdown over 10 en (<details> collapse)", "md_over10_en.golden", RenderMarkdown(over10Rep, "en", "db")},
		{"markdown over 10 vi (<details> collapse)", "md_over10_vi.golden", RenderMarkdown(over10Rep, "vi", "db")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantPath := filepath.Join("testdata", tc.golden)
			wantBytes, err := os.ReadFile(wantPath)
			if err != nil {
				t.Fatalf("đọc golden file %s: %v", wantPath, err)
			}
			want := string(wantBytes)
			if tc.got != want {
				t.Fatalf("đầu ra không khớp golden %s:\n--- GOT ---\n%s\n--- WANT ---\n%s", tc.golden, tc.got, want)
			}
		})
	}
}

func TestShouldUseColorAndNoColorEnv(t *testing.T) {
	t.Run("ShouldUseColor tắt khi NO_COLOR, TERM=dumb/rỗng hoặc non-TTY và bật trên char-device hợp lệ", func(t *testing.T) {
		var buf bytes.Buffer
		envOK := mapEnv(map[string]string{"TERM": "xterm-256color"})
		if ShouldUseColor(&buf, envOK) {
			t.Fatal("bytes.Buffer (non-TTY) không được bật màu ANSI")
		}

		devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		if err != nil {
			t.Fatalf("mở %s: %v", os.DevNull, err)
		}
		defer func() { _ = devNull.Close() }()

		if !ShouldUseColor(devNull, envOK) {
			t.Fatal("char-device với TERM=xterm-256color và không có NO_COLOR phải bật màu ANSI")
		}
		for _, tc := range []struct {
			name string
			env  map[string]string
		}{
			{"NO_COLOR=1", map[string]string{"NO_COLOR": "1", "TERM": "xterm-256color"}},
			{"NO_COLOR=any", map[string]string{"NO_COLOR": "true", "TERM": "xterm-256color"}},
			{"TERM=dumb", map[string]string{"TERM": "dumb"}},
			{"TERM empty", map[string]string{"TERM": ""}},
		} {
			if ShouldUseColor(devNull, mapEnv(tc.env)) {
				t.Fatalf("trường hợp %s phải tắt màu ANSI", tc.name)
			}
		}
	})
}

func TestRenderTextColorParityAndTC008InjectionSafety(t *testing.T) {
	t.Run("Color=true chỉ tô SGR tĩnh, strip SGR khớp 100% Color=false và 0 byte OSC/BiDi/newline forging", func(t *testing.T) {
		rep := buildSyntheticFailReport()
		rep.Findings[0].Message = "Drift \x1b]52;c;cGF5bG9hZA== \u202e\nERROR [BLOCKING] FAKE"
		rep.Findings[0].DocsURL = "https://nilgate.ap.vn/docs/rules/ng-db-drz-003)\x1b]52;c;YWJj"

		plain := RenderTextWithOptions(rep, "en", TextOptions{Color: false})
		colored := RenderTextWithOptions(rep, "en", TextOptions{Color: true})

		if strings.Contains(plain, "\x1b") {
			t.Fatalf("Color=false không được chứa byte ESC: %q", plain)
		}
		if !strings.Contains(colored, "\x1b[") {
			t.Fatalf("Color=true phải chứa mã SGR tĩnh trên nhãn cấu trúc: %q", colored)
		}
		stripped := reStaticSGR.ReplaceAllString(colored, "")
		if stripped != plain {
			t.Fatalf("sau khi bỏ SGR tĩnh phải khớp 100%% bản Color=false:\n--- STRIPPED ---\n%s\n--- PLAIN ---\n%s", stripped, plain)
		}
		for _, bad := range []string{"52;c;", "cGF5bG9hZA==", "\u202e", "\nERROR [BLOCKING] FAKE"} {
			if strings.Contains(plain, bad) || strings.Contains(colored, bad) {
				t.Fatalf("lọt payload nguy hiểm %q trong RenderText", bad)
			}
		}

		// TC-008: DocsURL độc hại bị chặn không dựng link Markdown.
		rep.Findings[0].DocsURL = "javascript:alert(1)"
		md := RenderMarkdown(rep, "en", "db")
		if strings.Contains(strings.ToLower(md), "javascript:") || strings.Contains(md, "](javascript:") {
			t.Fatalf("RenderMarkdown dựng liên kết DocsURL độc hại: %s", md)
		}
	})
}

func buildSyntheticFailReport() *EvidenceReport {
	return &EvidenceReport{
		Status:       StatusFail,
		ExitCode:     exitcode.Fail,
		Groups:       []string{"db"},
		PolicySource: "git:9f8e7d6c5b4a",
		PolicyDigest: "sha256:4c91e0a8b21f00112233445566778899",
		Findings: []Finding{{
			RuleID:           "NG-DB-DRZ-003",
			Group:            "db",
			Severity:         SeverityError,
			Mode:             "blocking",
			SuppressionState: "pending",
			Location:         Location{File: "drizzle/0041_users.sql", StartLine: 4, Column: 1},
			TargetObject:     &TargetObject{Schema: "public", Table: "users", Operation: "ALTER_TABLE"},
			Message:          "Column public.users.phone is NOT NULL in snapshot 0041 but nullable after applying SQL.",
			ImpactEstimate:   "Runtime schema mismatch against Drizzle TypeScript model.",
			SafeFixHint:      `Add ALTER TABLE "users" ALTER COLUMN "phone" SET NOT NULL; or regenerate snapshot.`,
			DocsURL:          "https://nilgate.ap.vn/docs/rules/ng-db-drz-003",
		}},
		CoverageGaps: []CoverageGap{{
			Category:  "out-of-model",
			RuleID:    "NG-DB-DRZ-003",
			Location:  Location{File: "drizzle/0041_users.sql", StartLine: 12, Column: 1},
			Construct: "CREATE_TRIGGER",
			Detail:    "Excluded from finite DDL projection M (review manually).",
		}},
		NewSuppressions: []NewSuppression{{
			RuleID:   "NG-DB-DRZ-003",
			Location: Location{File: "drizzle/0041_users.sql", StartLine: 3, Column: 1},
			Reason:   "legacy nullable phone backfill",
			State:    "pending",
		}},
	}
}

func buildSyntheticOver10Report(count int) *EvidenceReport {
	findings := make([]Finding, 0, count)
	for i := 1; i <= count; i++ {
		findings = append(findings, Finding{
			RuleID:      "NG-DB-DRZ-001",
			Group:       "db",
			Severity:    SeverityError,
			Mode:        "blocking",
			Location:    Location{File: fmt.Sprintf("drizzle/%04d_m.sql", i), StartLine: i},
			Message:     fmt.Sprintf("Synthetic finding %02d", i),
			SafeFixHint: fmt.Sprintf("Fix synthetic finding %02d", i),
			DocsURL:     "https://nilgate.ap.vn/docs/rules/ng-db-drz-001",
		})
	}
	return &EvidenceReport{
		Status:       StatusFail,
		ExitCode:     exitcode.Fail,
		Groups:       []string{"db"},
		PolicySource: "git:9f8e7d6c5b4a",
		PolicyDigest: "sha256:4c91e0a8b21f00112233445566778899",
		Findings:     findings,
	}
}

func mapEnv(vals map[string]string) func(string) string {
	return func(k string) string { return vals[k] }
}

func TestRenderEdgeCasesAndNilSafety(t *testing.T) {
	t.Run("xử lý an toàn nil report, severity warning/info, suppressed và incomplete trên cả text/markdown", func(t *testing.T) {
		if RenderText(nil, "en") != "" || RenderMarkdown(nil, "en", "db") != "" {
			t.Fatal("nil report phải trả chuỗi rỗng")
		}
		if ShouldUseColor(&bytes.Buffer{}, nil) {
			t.Fatal("non-TTY với getenv=nil phải trả false")
		}
		rep := &EvidenceReport{
			Status: StatusIncomplete, ExitCode: exitcode.Incomplete,
			PolicySource: "local", PolicyDigest: "sha256:short", IncompleteReason: "syntax fail",
			Findings: []Finding{
				{RuleID: "NG-1", Severity: SeverityWarning, Mode: "advisory", Message: "warn msg"},
				{RuleID: "NG-2", Severity: SeverityInfo, Mode: "advisory", Suppressed: true, SuppressionReason: "ok", TargetObject: &TargetObject{Operation: "DROP"}, Message: "info msg"},
			},
			NewSuppressions: []NewSuppression{{RuleID: "NG-2", State: "approved", Reason: "ok", ApprovedBy: "lead"}},
		}
		for _, lang := range []string{"en", "vi"} {
			txt := RenderTextWithOptions(rep, lang, TextOptions{Color: true})
			md := RenderMarkdown(rep, lang, "db")
			if !strings.Contains(txt, "WARN ") || !strings.Contains(txt, "INFO ") || !strings.Contains(txt, "approvedBy=lead") {
				t.Fatalf("(%s) thiếu nhánh warning/info/approvedBy trong text: %s", lang, txt)
			}
			if !strings.Contains(md, "syntax fail") || !strings.Contains(md, "`SUPPRESSED`") {
				t.Fatalf("(%s) thiếu nhánh incomplete/suppressed trong markdown: %s", lang, md)
			}
		}
	})
}
