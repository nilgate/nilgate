package pgparse

import (
	"errors"
	"fmt"
	"strings"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/redact"
	"github.com/nilgate/nilgate/internal/report"
)

const (
	// RuleIDParseError là mã quy tắc chuẩn cho lỗi phân tích cú pháp SQL dẫn tới INCOMPLETE (04-sdd §3).
	RuleIDParseError = "NG-DB-PARSE-001"

	// DocsURLParseError là liên kết tài liệu quy tắc NG-DB-PARSE-001.
	DocsURLParseError = "https://nilgate.ap.vn/docs/rules/ng-db-parse-001"
)

// ParseErrorCategory là tập allowlist tĩnh đóng phân loại lỗi parser, cấm tuyệt đối sao chép chuỗi lỗi gốc (S1/D8).
type ParseErrorCategory string

const (
	CategoryInvalidNULByte          ParseErrorCategory = "invalid_nul_byte"
	CategoryUnterminatedComment     ParseErrorCategory = "unterminated_comment"
	CategoryUnterminatedDollarQuote ParseErrorCategory = "unterminated_dollar_quote"
	CategoryUnterminatedString      ParseErrorCategory = "unterminated_string"
	CategoryUnterminatedIdentifier  ParseErrorCategory = "unterminated_identifier"
	CategoryUnexpectedEOF           ParseErrorCategory = "unexpected_eof"
	CategorySyntaxError             ParseErrorCategory = "syntax_error"
	CategoryParseFailure            ParseErrorCategory = "parse_failure"
)

var filePathWhitespaceReplacer = strings.NewReplacer("\r", "", "\n", "", "\t", " ")

// ParseDiagnostic lưu chẩn đoán lỗi parser đã cắt sạch 100% SQL token/literal (BR-012 / ADR-001 §4 S1).
type ParseDiagnostic struct {
	RuleID     string
	Category   ParseErrorCategory
	File       string
	Line       int
	Column     int
	Incomplete bool
	ExitCode   int
}

// SanitizeParseError cắt bỏ 100% token/literal SQL tại biên lỗi parser và trả ParseDiagnostic gắn NG-DB-PARSE-001.
func SanitizeParseError(filePath string, err error) *ParseDiagnostic {
	if err == nil {
		return nil
	}
	category := CategoryParseFailure
	line, col := 0, 0

	var rawErr *RawParseError
	if errors.As(err, &rawErr) {
		category = classifyRawParseError(rawErr)
		if rawErr.Line > 0 {
			line = rawErr.Line
		}
		if rawErr.Column > 0 {
			col = rawErr.Column
		}
	}
	return &ParseDiagnostic{
		RuleID:     RuleIDParseError,
		Category:   category,
		File:       sanitizeFilePath(filePath),
		Line:       line,
		Column:     col,
		Incomplete: true,
		ExitCode:   exitcode.Incomplete,
	}
}

func classifyRawParseError(rawErr *RawParseError) ParseErrorCategory {
	if rawErr == nil {
		return CategoryParseFailure
	}
	lower := strings.ToLower(rawErr.rawMessage)
	switch {
	case rawErr.FuncName == "nul_byte_guard" || strings.Contains(lower, "invalid byte sequence"):
		return CategoryInvalidNULByte
	case strings.Contains(lower, "unterminated /* comment"):
		return CategoryUnterminatedComment
	case strings.Contains(lower, "unterminated dollar-quoted string"):
		return CategoryUnterminatedDollarQuote
	case strings.Contains(lower, "unterminated quoted string") ||
		strings.Contains(lower, "unterminated hexadecimal") ||
		strings.Contains(lower, "unterminated bit"):
		return CategoryUnterminatedString
	case strings.Contains(lower, "unterminated quoted identifier"):
		return CategoryUnterminatedIdentifier
	case strings.Contains(lower, "at end of input"):
		return CategoryUnexpectedEOF
	case strings.Contains(lower, "syntax error"):
		return CategorySyntaxError
	default:
		return CategoryParseFailure
	}
}

func sanitizeFilePath(filePath string) string {
	trimmed := strings.TrimSpace(filePath)
	if trimmed == "" {
		return ""
	}
	clean := redact.EncodeText(redact.New().Text(trimmed))
	return strings.TrimSpace(filePathWhitespaceReplacer.Replace(clean))
}

// Error trả về thông điệp lỗi cấu trúc tĩnh, tuyệt đối không chứa rawMessage hay literal SQL.
func (d *ParseDiagnostic) Error() string {
	diag := d.orDefault()
	if diag.Line > 0 && diag.Column > 0 {
		return fmt.Sprintf("%s [%s] at line %d, column %d (raw SQL token redacted)", diag.RuleID, diag.Category, diag.Line, diag.Column)
	}
	return fmt.Sprintf("%s [%s] (raw SQL token redacted)", diag.RuleID, diag.Category)
}

// ToFinding chuyển ParseDiagnostic sang report.Finding gắn NG-DB-PARSE-001 với thông điệp song ngữ an toàn.
func (d *ParseDiagnostic) ToFinding(lang string) report.Finding {
	diag := d.orDefault()
	return report.Finding{
		RuleID:   RuleIDParseError,
		Group:    "db",
		Severity: report.SeverityError,
		Location: report.Location{
			File:      diag.File,
			StartLine: diag.Line,
			EndLine:   diag.Line,
			Column:    diag.Column,
		},
		Message:     diag.localizedMessage(lang),
		SafeFixHint: diag.localizedFixHint(lang),
		DocsURL:     DocsURLParseError,
	}
}

// IncompleteReason tạo lý do INCOMPLETE song ngữ cấu trúc cho EvidenceReport mà không rò literal SQL.
func (d *ParseDiagnostic) IncompleteReason(lang string) string {
	diag := d.orDefault()
	loc := diag.formatLocationSuffix()
	if lang == "vi" {
		return fmt.Sprintf("%s: không thể phân tích cú pháp SQL [%s]%s (đã ẩn token SQL gốc để bảo vệ dữ liệu)", RuleIDParseError, diag.Category, loc)
	}
	return fmt.Sprintf("%s: unable to parse SQL [%s]%s (raw SQL token redacted for safety)", RuleIDParseError, diag.Category, loc)
}

func (d *ParseDiagnostic) orDefault() ParseDiagnostic {
	if d == nil {
		return ParseDiagnostic{
			RuleID:     RuleIDParseError,
			Category:   CategoryParseFailure,
			Incomplete: true,
			ExitCode:   exitcode.Incomplete,
		}
	}
	cat := d.Category
	if !isAllowedParseCategory(cat) {
		cat = CategoryParseFailure
	}
	return ParseDiagnostic{
		RuleID:     RuleIDParseError,
		Category:   cat,
		File:       sanitizeFilePath(d.File),
		Line:       max(0, d.Line),
		Column:     max(0, d.Column),
		Incomplete: true,
		ExitCode:   exitcode.Incomplete,
	}
}

func isAllowedParseCategory(cat ParseErrorCategory) bool {
	switch cat {
	case CategoryInvalidNULByte,
		CategoryUnterminatedComment,
		CategoryUnterminatedDollarQuote,
		CategoryUnterminatedString,
		CategoryUnterminatedIdentifier,
		CategoryUnexpectedEOF,
		CategorySyntaxError,
		CategoryParseFailure:
		return true
	default:
		return false
	}
}

func (d ParseDiagnostic) formatLocationSuffix() string {
	switch {
	case d.File != "" && d.Line > 0 && d.Column > 0:
		return fmt.Sprintf(" at %s:%d:%d", d.File, d.Line, d.Column)
	case d.Line > 0 && d.Column > 0:
		return fmt.Sprintf(" at line %d, column %d", d.Line, d.Column)
	case d.File != "":
		return fmt.Sprintf(" in %s", d.File)
	default:
		return ""
	}
}

func (d ParseDiagnostic) localizedMessage(lang string) string {
	if lang == "vi" {
		if d.Line > 0 && d.Column > 0 {
			return fmt.Sprintf("Lỗi phân tích cú pháp PostgreSQL [%s] tại dòng %d, cột %d; toàn bộ token SQL gốc đã bị cắt bỏ theo BR-012.", d.Category, d.Line, d.Column)
		}
		return fmt.Sprintf("Lỗi phân tích cú pháp PostgreSQL [%s]; toàn bộ token SQL gốc đã bị cắt bỏ theo BR-012.", d.Category)
	}
	if d.Line > 0 && d.Column > 0 {
		return fmt.Sprintf("PostgreSQL parse error [%s] at line %d, column %d; raw SQL tokens were redacted per BR-012.", d.Category, d.Line, d.Column)
	}
	return fmt.Sprintf("PostgreSQL parse error [%s]; raw SQL tokens were redacted per BR-012.", d.Category)
}

func (d ParseDiagnostic) localizedFixHint(lang string) string {
	if lang == "vi" {
		return "Kiểm tra cú pháp SQL PostgreSQL, dấu đóng chuỗi/chú thích, byte NUL và dấu tách '--> statement-breakpoint' tại vị trí được báo rồi chạy lại nilgate."
	}
	return "Check PostgreSQL SQL syntax, string/comment delimiters, embedded NUL bytes, and Drizzle '--> statement-breakpoint' separators at the reported location, then re-run nilgate."
}
