package suppression

import (
	"bytes"
	"strings"
	"time"

	"github.com/nilgate/nilgate/internal/report"
)

// State biểu diễn trạng thái vòng đời của một chỉ thị miễn trừ nilgate-ignore.
type State string

const (
	StateActive     State = "active"     // hiệu lực cục bộ khi không khóa chính sách từ nhánh chuẩn
	StateHistorical State = "historical" // tồn tại nguyên vẹn trong tệp lịch sử khớp baseFileBytes
	StatePending    State = "pending"    // mới thêm hoặc nằm trên tệp bị sửa trong PR khi khóa nhánh chuẩn
	StateExpired    State = "expired"    // ngày until nhỏ hơn ngày UTC của evaluationTime
	StateInvalid    State = "invalid"    // sai cú pháp đóng, chứa wildcard * hoặc mã quy tắc chưa đăng ký
)

// AnalyzeOptions cấu hình đầu vào cho bộ phân tích miễn trừ SQL theo đặc tả SPEC-002.
type AnalyzeOptions struct {
	SQLBytes             []byte
	FileRelPath          string
	BaseFileBytes        []byte
	HasBaseFile          bool
	RegisteredRules      map[string]bool
	EvaluationTime       time.Time
	PolicyLockedFromBase bool
	Lang                 string
	Scanner              CommentScanner
}

// AnalyzeResult chứa SQL đã tẩy chỉ thị ngoại lai, danh sách miễn trừ, miễn trừ chờ duyệt và phát hiện lỗi.
type AnalyzeResult struct {
	SanitizedSQLForSubtools []byte
	Directives              []Directive
	NewSuppressions         []Directive
	InvalidFindings         []report.Finding
}

// AnalyzeSQL quét chú thích SQL thật, tẩy chỉ thị ngoại lai, phân tích ngữ pháp đóng và áp máy trạng thái PR.
func AnalyzeSQL(opts AnalyzeOptions) AnalyzeResult {
	scanner := opts.Scanner
	if scanner == nil {
		scanner = ScanSQLComments
	}
	tokens, _ := scanner(opts.SQLBytes)
	res := AnalyzeResult{
		SanitizedSQLForSubtools: ScrubForeignDirectives(opts.SQLBytes, tokens),
		Directives:              make([]Directive, 0),
		NewSuppressions:         make([]Directive, 0),
		InvalidFindings:         make([]report.Finding, 0),
	}

	todayUTC := time.Date(
		opts.EvaluationTime.UTC().Year(),
		opts.EvaluationTime.UTC().Month(),
		opts.EvaluationTime.UTC().Day(),
		0, 0, 0, 0, time.UTC,
	)
	isUnmodifiedHistorical := opts.PolicyLockedFromBase && opts.HasBaseFile && bytes.Equal(opts.SQLBytes, opts.BaseFileBytes)

	for _, tok := range tokens {
		for _, item := range extractClausesFromToken(tok) {
			parsed := parseDirectiveClause(item.clause, todayUTC, opts.RegisteredRules)
			targetLine := computeTargetLine(opts.SQLBytes, tokens, tok, item.line)
			if parsed.errCode != "" {
				appendInvalidDirective(&res, opts.FileRelPath, item.line, targetLine, parsed, opts.Lang)
				continue
			}
			appendValidDirectives(&res, opts, item.line, targetLine, parsed, isUnmodifiedHistorical)
		}
	}
	return res
}

func appendInvalidDirective(res *AnalyzeResult, fileRelPath string, line, targetLine int, parsed parsedClause, lang string) {
	state := StateInvalid
	if parsed.isExpired {
		state = StateExpired
	}
	ruleID := ""
	if len(parsed.ruleIDs) > 0 {
		ruleID = parsed.ruleIDs[0]
	}
	finding := newInvalidSuppressionFinding(fileRelPath, line, parsed.errCode, lang)
	res.InvalidFindings = append(res.InvalidFindings, finding)
	res.Directives = append(res.Directives, Directive{
		RuleID:      ruleID,
		Reason:      parsed.reason,
		Until:       parsed.until,
		File:        fileRelPath,
		Line:        line,
		TargetLine:  targetLine,
		Valid:       false,
		State:       state,
		InvalidNote: finding.Message,
	})
}

func appendValidDirectives(res *AnalyzeResult, opts AnalyzeOptions, line, targetLine int, parsed parsedClause, isUnmodifiedHistorical bool) {
	state := StateActive
	if opts.PolicyLockedFromBase {
		if isUnmodifiedHistorical {
			state = StateHistorical
		} else {
			state = StatePending
		}
	}
	for _, ruleID := range parsed.ruleIDs {
		d := Directive{
			RuleID:     ruleID,
			Reason:     parsed.reason,
			Until:      parsed.until,
			File:       opts.FileRelPath,
			Line:       line,
			TargetLine: targetLine,
			Valid:      true,
			State:      state,
		}
		res.Directives = append(res.Directives, d)
		if state == StatePending {
			res.NewSuppressions = append(res.NewSuppressions, d)
		}
	}
}

// computeTargetLine dựa trực tiếp trên mảng CommentToken:
// - Nếu có mã SQL đứng trước chú thích trên cùng dòng -> áp cho chính dòng directiveLine.
// - Nếu chú thích đứng riêng -> bỏ qua mọi khoảng trắng và chú thích liên tiếp sau nó để lấy dòng mã SQL đầu tiên.
func computeTargetLine(sqlBytes []byte, tokens []CommentToken, tok CommentToken, directiveLine int) int {
	if hasCodeBeforeTokenOnLine(sqlBytes, tokens, tok) {
		return directiveLine
	}
	n := len(sqlBytes)
	tIdx := 0
	for pos := tok.End; pos < n; {
		for tIdx < len(tokens) && tokens[tIdx].End <= pos {
			tIdx++
		}
		if tIdx < len(tokens) && pos >= tokens[tIdx].Start && pos < tokens[tIdx].End {
			pos = tokens[tIdx].End
			continue
		}
		b := sqlBytes[pos]
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			pos++
			continue
		}
		return 1 + bytes.Count(sqlBytes[:pos], []byte{'\n'})
	}
	return tok.Line + strings.Count(tok.Text, "\n") + 1
}

func hasCodeBeforeTokenOnLine(sqlBytes []byte, tokens []CommentToken, tok CommentToken) bool {
	if tok.Start <= 0 || tok.Start > len(sqlBytes) {
		return false
	}
	lineStart := bytes.LastIndexByte(sqlBytes[:tok.Start], '\n') + 1
	tIdx := 0
	for pos := lineStart; pos < tok.Start; {
		for tIdx < len(tokens) && tokens[tIdx].End <= pos {
			tIdx++
		}
		if tIdx < len(tokens) && pos >= tokens[tIdx].Start && pos < tokens[tIdx].End {
			pos = tokens[tIdx].End
			continue
		}
		b := sqlBytes[pos]
		if b != ' ' && b != '\t' && b != '\r' {
			return true
		}
		pos++
	}
	return false
}
