// Package presentation ánh xạ kết quả VerifyNetStateDrift sang report.Finding (NG-DB-DRZ-003) và report.CoverageGap.
package presentation

import (
	"fmt"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
	"github.com/nilgate/nilgate/internal/pgparse"
	"github.com/nilgate/nilgate/internal/report"
)

const (
	// RuleIDNetStateDrift là mã quy tắc lệch trạng thái tĩnh giữa .sql và snapshot (04-sdd §3).
	RuleIDNetStateDrift = "NG-DB-DRZ-003"
	// DocsURLNetStateDrift là liên kết tài liệu cho NG-DB-DRZ-003.
	DocsURLNetStateDrift = "https://nilgate.ap.vn/docs/rules/ng-db-drz-003"
)

// MappedDriftResult gom danh sách Finding, CoverageGap và trạng thái INCOMPLETE của net-state-drift.
type MappedDriftResult struct {
	Findings         []report.Finding
	CoverageGaps     []report.CoverageGap
	Incomplete       bool
	IncompleteReason string
}

// MapDriftOutput ánh xạ đầu ra VerifyNetStateDrift sang Finding song ngữ en/vi và CoverageGap chuẩn schema.
func MapDriftOutput(lang string, out application.VerifyDriftOutput) MappedDriftResult {
	res := MappedDriftResult{
		Findings:     make([]report.Finding, 0, len(out.Findings)+len(out.ParseFailures)+len(out.SnapshotFailures)),
		CoverageGaps: make([]report.CoverageGap, 0, len(out.CoverageGaps)),
		Incomplete:   out.Incomplete,
	}
	var reasons []string

	for _, sf := range out.Findings {
		res.Findings = append(res.Findings, mapDriftFinding(sf, lang))
	}
	for _, gap := range out.CoverageGaps {
		res.CoverageGaps = append(res.CoverageGaps, mapCoverageGap(gap, lang))
	}
	for _, dyn := range out.DynamicIssues {
		res.Incomplete = true
		reasons = append(reasons, formatDynamicReason(dyn, lang))
	}
	for _, pf := range out.ParseFailures {
		res.Incomplete = true
		res.Findings = append(res.Findings, mapParseFailureFinding(pf, lang))
		reasons = append(reasons, formatParseReason(pf, lang))
	}
	for _, sf := range out.SnapshotFailures {
		res.Incomplete = true
		res.Findings = append(res.Findings, mapSnapshotFailureFinding(sf, lang))
		reasons = append(reasons, formatSnapshotReason(sf, lang))
	}
	for _, af := range out.ApplyFailures {
		res.Incomplete = true
		reasons = append(reasons, formatApplyReason(af, lang))
	}

	if res.Incomplete {
		res.IncompleteReason = strings.Join(dedupeNonEmpty(reasons), "; ")
		if res.IncompleteReason == "" {
			res.IncompleteReason = defaultDriftIncompleteReason(lang)
		}
	}
	return res
}

func mapDriftFinding(sf application.StepDriftFinding, lang string) report.Finding {
	loc := report.Location{File: sf.MainSQLFile}
	if loc.File != "" {
		loc.StartLine, loc.EndLine = 1, 1
	}
	return report.Finding{
		RuleID:   RuleIDNetStateDrift,
		Group:    "db",
		Severity: report.SeverityError,
		Mode:     "blocking",
		Location: loc,
		TargetObject: &report.TargetObject{
			Schema:    sf.Item.Schema,
			Table:     sf.Item.Table,
			Operation: string(sf.Item.Kind),
		},
		Message:     formatDriftMessage(sf.Item, lang),
		SafeFixHint: formatDriftFixHint(sf.Item, lang),
		DocsURL:     DocsURLNetStateDrift,
	}
}

func mapCoverageGap(gap domain.DomainCoverageGap, lang string) report.CoverageGap {
	detail := fmt.Sprintf("Statement construct %q lies outside the static projection domain M and was recorded transparently without assuming schema drift.", gap.Construct)
	if lang == "vi" {
		detail = fmt.Sprintf("Câu lệnh dạng %q nằm ngoài miền chiếu tĩnh M và được ghi nhận minh bạch thay vì suy đoán.", gap.Construct)
	}
	return report.CoverageGap{
		Category:  gap.Category,
		RuleID:    RuleIDNetStateDrift,
		Location:  report.Location{File: gap.File, StartLine: gap.Line},
		Construct: gap.Construct,
		Detail:    detail,
	}
}

func mapParseFailureFinding(pf application.SQLParseFailure, lang string) report.Finding {
	msg := fmt.Sprintf("SQL syntax parse failure [%s] in %q; failing closed to INCOMPLETE (raw SQL redacted).", pf.Category, pf.File)
	hint := "Fix the PostgreSQL syntax error in the migration SQL file and re-run nilgate."
	if lang == "vi" {
		msg = fmt.Sprintf("Lỗi phân tích cú pháp SQL [%s] tại %q; dừng an toàn sang INCOMPLETE (đã ẩn nội dung gốc).", pf.Category, pf.File)
		hint = "Sửa lỗi cú pháp PostgreSQL trong tệp SQL migration rồi chạy lại nilgate."
	}
	return report.Finding{
		RuleID:       pgparse.RuleIDParseError,
		Group:        "db",
		Severity:     report.SeverityError,
		Location:     report.Location{File: pf.File, StartLine: pf.Line, Column: pf.Column},
		TargetObject: &report.TargetObject{Operation: pf.Category},
		Message:      msg,
		SafeFixHint:  hint,
		DocsURL:      pgparse.DocsURLParseError,
	}
}

func mapSnapshotFailureFinding(sf application.SnapshotLoadFailure, lang string) report.Finding {
	msg := fmt.Sprintf("Unable to decode Drizzle snapshot metadata [%s] in %q; failing closed to INCOMPLETE.", sf.Kind, sf.File)
	hint := "Verify the Drizzle snapshot JSON format and version, then regenerate with 'drizzle-kit generate'."
	if lang == "vi" {
		msg = fmt.Sprintf("Không thể giải mã siêu dữ liệu snapshot Drizzle [%s] tại %q; dừng an toàn sang INCOMPLETE.", sf.Kind, sf.File)
		hint = "Kiểm tra định dạng/phiên bản JSON của snapshot Drizzle và đồng bộ lại bằng 'drizzle-kit generate'."
	}
	loc := report.Location{File: sf.File}
	if loc.File != "" {
		loc.StartLine, loc.EndLine = 1, 1
	}
	return report.Finding{
		RuleID:       pgparse.RuleIDParseError,
		Group:        "db",
		Severity:     report.SeverityError,
		Location:     loc,
		TargetObject: &report.TargetObject{Operation: sf.Kind},
		Message:      msg,
		SafeFixHint:  hint,
		DocsURL:      pgparse.DocsURLParseError,
	}
}

func formatDriftMessage(it domain.DriftItem, lang string) string {
	target := it.ObjectName
	if it.Table != "" && it.ObjectName != it.Table {
		target = it.Schema + "." + it.Table + "." + it.ObjectName
	} else if it.Schema != "" {
		target = it.Schema + "." + it.ObjectName
	}
	if lang == "vi" {
		if it.Attribute != "" {
			return fmt.Sprintf("Lệch trạng thái tĩnh (%s) trên %q thuộc tính %q: snapshot kỳ vọng %q nhưng thực thi SQL ra %q.",
				it.Kind, target, it.Attribute, it.ExpectedMeta, it.ActualMeta)
		}
		return fmt.Sprintf("Lệch trạng thái tĩnh (%s) trên %q: snapshot kỳ vọng %q nhưng thực thi SQL ra %q.",
			it.Kind, target, it.ExpectedMeta, it.ActualMeta)
	}
	if it.Attribute != "" {
		return fmt.Sprintf("Static net-state drift (%s) on %q attribute %q: snapshot expects %q, SQL produces %q.",
			it.Kind, target, it.Attribute, it.ExpectedMeta, it.ActualMeta)
	}
	return fmt.Sprintf("Static net-state drift (%s) on %q: snapshot expects %q, SQL produces %q.",
		it.Kind, target, it.ExpectedMeta, it.ActualMeta)
}

func formatDriftFixHint(it domain.DriftItem, lang string) string {
	if it.SuggestedDDL != "" {
		if lang == "vi" {
			return fmt.Sprintf("Đồng bộ lại tệp .sql migration (hoặc outOfBandDir cho chỉ mục CONCURRENTLY): %s", it.SuggestedDDL)
		}
		return fmt.Sprintf("Align the SQL migration (or outOfBandDir for CONCURRENTLY indexes): %s", it.SuggestedDDL)
	}
	if lang == "vi" {
		return "Đồng bộ lại tệp .sql migration và snapshot Drizzle tương ứng bằng 'drizzle-kit generate' rồi chạy lại nilgate."
	}
	return "Reconcile the migration .sql file with the Drizzle snapshot via 'drizzle-kit generate', then re-run nilgate."
}

func formatDynamicReason(dyn domain.DynamicStatementDiagnostic, lang string) string {
	if lang == "vi" {
		return fmt.Sprintf("%s: câu lệnh động/chưa mô hình hóa [%s] tại %s:%d không thể xác minh tĩnh", RuleIDNetStateDrift, dyn.Construct, dyn.File, dyn.Line)
	}
	return fmt.Sprintf("%s: dynamic/unmodeled statement [%s] at %s:%d cannot be statically verified", RuleIDNetStateDrift, dyn.Construct, dyn.File, dyn.Line)
}

func formatParseReason(pf application.SQLParseFailure, lang string) string {
	if lang == "vi" {
		return fmt.Sprintf("%s: lỗi cú pháp SQL [%s] tại %s:%d", pgparse.RuleIDParseError, pf.Category, pf.File, pf.Line)
	}
	return fmt.Sprintf("%s: SQL parse failure [%s] at %s:%d", pgparse.RuleIDParseError, pf.Category, pf.File, pf.Line)
}

func formatSnapshotReason(sf application.SnapshotLoadFailure, lang string) string {
	if lang == "vi" {
		return fmt.Sprintf("%s: lỗi siêu dữ liệu snapshot [%s] tại %s", pgparse.RuleIDParseError, sf.Kind, sf.File)
	}
	return fmt.Sprintf("%s: snapshot metadata failure [%s] at %s", pgparse.RuleIDParseError, sf.Kind, sf.File)
}

func formatApplyReason(af application.ApplyFailureRecord, lang string) string {
	if lang == "vi" {
		return fmt.Sprintf("%s: không thể áp dụng lệnh DDL [%s] tại %s:%d", RuleIDNetStateDrift, af.Kind, af.File, af.Line)
	}
	return fmt.Sprintf("%s: unable to apply DDL statement [%s] at %s:%d", RuleIDNetStateDrift, af.Kind, af.File, af.Line)
}

func defaultDriftIncompleteReason(lang string) string {
	if lang == "vi" {
		return "không thể hoàn tất đối soát trạng thái tĩnh giữa SQL và snapshot một cách an toàn"
	}
	return "static net-state drift verification could not complete safely"
}

func dedupeNonEmpty(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, s := range items {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
