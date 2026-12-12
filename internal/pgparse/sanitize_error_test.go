package pgparse

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"golang.org/x/text/unicode/norm"

	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

func TestSanitizeParseErrorCategoriesAndNil(t *testing.T) {
	t.Run("trả nil khi err==nil, an toàn nil receiver và phân loại đúng đủ 8 nhóm allowlist", func(t *testing.T) {
		if got := SanitizeParseError("a.sql", nil); got != nil {
			t.Fatalf("kỳ vọng nil khi err==nil, nhận %+v", got)
		}
		var nilDiag *ParseDiagnostic
		if !strings.Contains(nilDiag.Error(), RuleIDParseError) || nilDiag.ToFinding("vi").RuleID != RuleIDParseError || !strings.Contains(nilDiag.IncompleteReason("en"), RuleIDParseError) {
			t.Fatalf("nilDiag phải an toàn khi gọi Error/ToFinding/IncompleteReason: %q", nilDiag.Error())
		}
		if d := SanitizeParseError("", errors.New("boom")); d == nil || d.File != "" {
			t.Fatalf("SanitizeParseError với đường dẫn rỗng bất thường: %+v", d)
		}

		bundle := synthetic.NewGenerator(42).BuildTrapBundle()
		tampered := &ParseDiagnostic{RuleID: "FAKE", Category: ParseErrorCategory(bundle.CCCD), File: bundle.DSN, Line: -3, Column: -1}
		if strings.Contains(tampered.Error(), bundle.CCCD) || strings.Contains(tampered.IncompleteReason("vi"), bundle.DSN) || tampered.ToFinding("en").Location.StartLine != 0 {
			t.Fatalf("ParseDiagnostic tạo trực tiếp bằng struct literal vẫn phải khóa cứng allowlist: %q", tampered.Error())
		}
		cases := []struct {
			name     string
			err      error
			wantCat  ParseErrorCategory
			wantLine bool
		}{
			{"invalid_nul_byte", parseErrOf(t, "SELECT 1;\x00DROP TABLE t;"), CategoryInvalidNULByte, true},
			{"unterminated_comment", parseErrOf(t, "SELECT 1; /* chưa đóng"), CategoryUnterminatedComment, true},
			{"unterminated_dollar_quote", parseErrOf(t, "SELECT $tag$chưa đóng"), CategoryUnterminatedDollarQuote, true},
			{"unterminated_string", parseErrOf(t, "SELECT 'chưa đóng"), CategoryUnterminatedString, true},
			{"unterminated_identifier", parseErrOf(t, `SELECT "chua_dong`), CategoryUnterminatedIdentifier, true},
			{"unexpected_eof", parseErrOf(t, "SELECT 1 FROM"), CategoryUnexpectedEOF, true},
			{"syntax_error", parseErrOf(t, "CREAT TABLE t (id int4);"), CategorySyntaxError, true},
			{"parse_failure", errors.New("custom failure " + bundle.CCCD), CategoryParseFailure, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dirtyPath := "drizzle/\x1b[31m0001-" + bundle.CCCD + "-" + bundle.Email + "\n.sql"
				diag := SanitizeParseError(dirtyPath, tc.err)
				assertDiagnosticContract(t, diag, tc.wantCat, tc.wantLine, bundle.CCCD)
			})
		}
	})
}

func parseErrOf(t *testing.T, sqlText string) error {
	t.Helper()
	_, err := ParseSQL(sqlText)
	if err == nil {
		t.Fatalf("kỳ vọng ParseSQL(%q) trả lỗi nhưng lại thành công", sqlText)
	}
	return err
}

func assertDiagnosticContract(t *testing.T, diag *ParseDiagnostic, wantCat ParseErrorCategory, wantLine bool, secret string) {
	t.Helper()
	if diag == nil {
		t.Fatal("SanitizeParseError trả về nil cho lỗi khác nil")
	}
	if diag.RuleID != RuleIDParseError || diag.Category != wantCat || !diag.Incomplete || diag.ExitCode != exitcode.Incomplete {
		t.Fatalf("chẩn đoán không khớp hợp đồng: %+v (kỳ vọng category=%s)", diag, wantCat)
	}
	if wantLine && (diag.Line <= 0 || diag.Column <= 0) {
		t.Fatalf("kỳ vọng tọa độ dương cho %s, nhận (%d:%d)", wantCat, diag.Line, diag.Column)
	}
	if !wantLine && (diag.Line != 0 || diag.Column != 0) {
		t.Fatalf("lỗi ngoài RawParseError phải giữ tọa độ (0:0), nhận (%d:%d)", diag.Line, diag.Column)
	}
	if strings.ContainsAny(diag.File, "\x1b\n\r") || strings.Contains(diag.File, secret) {
		t.Fatalf("đường dẫn tệp chưa được che lọc sạch: %q", diag.File)
	}
	for _, lang := range []string{"en", "vi"} {
		f := diag.ToFinding(lang)
		reason := diag.IncompleteReason(lang)
		if f.RuleID != RuleIDParseError || f.Group != "db" || f.Severity != report.SeverityError || f.DocsURL != DocsURLParseError {
			t.Fatalf("Finding (%s) không khớp catalog NG-DB-PARSE-001: %+v", lang, f)
		}
		if f.Message == "" || f.SafeFixHint == "" || reason == "" {
			t.Fatalf("Finding/IncompleteReason (%s) không được rỗng", lang)
		}
		for _, text := range []string{diag.Error(), f.Message, f.SafeFixHint, reason} {
			if strings.Contains(text, secret) {
				t.Fatalf("rò rỉ dữ liệu bí mật trong chẩn đoán (%s): %q", lang, text)
			}
		}
	}
}

type parseErrorPlugin struct {
	diag *ParseDiagnostic
}

func (p parseErrorPlugin) Name() string { return "db" }

func (p parseErrorPlugin) Run(_ context.Context, req engine.RunRequest) engine.GroupResult {
	return engine.GroupResult{
		Group:            "db",
		Findings:         []report.Finding{p.diag.ToFinding(req.Lang)},
		Incomplete:       p.diag.Incomplete,
		IncompleteReason: p.diag.IncompleteReason(req.Lang),
	}
}

func TestTC007SanitizeParseErrorFourChannels(t *testing.T) {
	t.Run("TC-007: lỗi cú pháp chứa đủ bẫy PII/DSN/DETAIL trả INCOMPLETE mã 3 với 0 byte rò rỉ trên cả 4 kênh en/vi", func(t *testing.T) {
		bundle := synthetic.NewGenerator(42).BuildTrapBundle()
		sqlText := buildTC007TrapSQL(bundle)
		_, parseErr := ParseSQL(sqlText)
		if parseErr == nil {
			t.Fatal("kỳ vọng ParseSQL báo lỗi cú pháp trên SQL bẫy TC-007")
		}
		diag := SanitizeParseError("drizzle/0001_seed.sql", parseErr)
		if diag == nil || diag.Line != 5 || diag.Column != 3 || diag.ExitCode != exitcode.Incomplete {
			t.Fatalf("tọa độ/mã thoát chẩn đoán TC-007 sai: %+v", diag)
		}

		traps := collectTC007Traps(bundle)
		workDir := t.TempDir()
		for _, lang := range []string{"en", "vi"} {
			eng := engine.New()
			eng.Register(parseErrorPlugin{diag: diag})
			rep, err := eng.Execute(context.Background(), engine.Options{
				WorkDir:     workDir,
				DisableDiff: true,
				Groups:      []string{"db"},
				Lang:        lang,
			})
			if err != nil {
				t.Fatalf("Engine.Execute (%s) thất bại: %v", lang, err)
			}
			assertTC007ReportAndFourChannels(t, rep, lang, traps)
		}
	})
}

func buildTC007TrapSQL(b synthetic.TrapBundle) string {
	return strings.Join([]string{
		"-- chú thích tiếng Việt dài trước breakpoint",
		"CREATE TABLE ok_accounts (id int4 PRIMARY KEY);",
		"--> statement-breakpoint",
		"-- đoạn hai có tiếng Việt",
		"  CREAT TABLE leak_test (v text DEFAULT '" + b.CCCD + "' '" + b.CCCDFullwidth + "' '" +
			b.PhonePlain + "' '" + b.PhoneNFD + "' '" + b.PhoneZeroWidth + "' '" + b.Email + "' '" +
			b.DSN + "' '" + b.JWT + "' '" + b.APIKey + "' '" + b.PEMKey + "');",
		"DETAIL: Key (cccd)=(" + b.CCCD + ").",
	}, "\n")
}

func collectTC007Traps(b synthetic.TrapBundle) []string {
	dsnPassword := ""
	if at := strings.Index(b.DSN, "@"); at > 0 {
		if colon := strings.LastIndex(b.DSN[:at], ":"); colon > 0 {
			dsnPassword = b.DSN[colon+1 : at]
		}
	}
	return []string{
		b.CCCD, b.CCCDFullwidth, b.PhonePlain, b.PhoneNFD, b.PhoneZeroWidth,
		b.Email, b.DSN, dsnPassword, b.JWT, b.APIKey, b.PEMKey, "DETAIL:",
	}
}

func assertTC007ReportAndFourChannels(t *testing.T, rep *report.EvidenceReport, lang string, traps []string) {
	t.Helper()
	if rep.Status != report.StatusIncomplete || rep.ExitCode != exitcode.Incomplete {
		t.Fatalf("TC-007 (%s) phải trả INCOMPLETE mã 3, nhận status=%s exit=%d", lang, rep.Status, rep.ExitCode)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].RuleID != RuleIDParseError || rep.Findings[0].Location.StartLine != 5 || rep.Findings[0].Location.Column != 3 {
		t.Fatalf("Finding TC-007 (%s) không khớp: %+v", lang, rep.Findings)
	}
	jsonBytes, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("json.Marshal (%s) thất bại: %v", lang, err)
	}
	sarifBytes, err := report.RenderSARIF(rep)
	if err != nil {
		t.Fatalf("RenderSARIF (%s) thất bại: %v", lang, err)
	}
	channels := map[string]string{
		"text":     report.RenderText(rep, lang),
		"markdown": report.RenderMarkdown(rep, lang, "db"),
		"json":     string(jsonBytes),
		"sarif":    string(sarifBytes),
	}
	for name, payload := range channels {
		nfkcPayload := norm.NFKC.String(payload)
		for _, secret := range traps {
			if secret == "" {
				continue
			}
			if strings.Contains(payload, secret) || strings.Contains(nfkcPayload, norm.NFKC.String(secret)) {
				t.Fatalf("kênh %s (%s) bị rò rỉ bẫy TC-007 (%q)", name, lang, secret)
			}
		}
	}
}
