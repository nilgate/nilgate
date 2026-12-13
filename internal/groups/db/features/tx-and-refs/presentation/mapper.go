package presentation

import (
	"fmt"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/domain"
	"github.com/nilgate/nilgate/internal/pgparse"
	"github.com/nilgate/nilgate/internal/report"
)

const (
	// RuleIDTxSafety là mã quy tắc an toàn giao dịch CONCURRENTLY / ENUM (04-sdd §3).
	RuleIDTxSafety = "NG-DB-DRZ-002"
	// DocsURLTxSafety là liên kết tài liệu cho NG-DB-DRZ-002.
	DocsURLTxSafety = "https://nilgate.ap.vn/docs/rules/ng-db-drz-002"
	// RuleIDStaleRef là mã quy tắc tham chiếu tồn đọng & cảnh báo 2 pha DROP/RENAME (04-sdd §3).
	RuleIDStaleRef = "NG-DB-DRZ-005"
	// DocsURLStaleRef là liên kết tài liệu cho NG-DB-DRZ-005.
	DocsURLStaleRef = "https://nilgate.ap.vn/docs/rules/ng-db-drz-005"
)

// MappedTxRefsResult gom danh sách Finding, CoverageGap và trạng thái INCOMPLETE của tx-and-refs.
type MappedTxRefsResult struct {
	Findings               []report.Finding
	CoverageGaps           []report.CoverageGap
	KnownPartitionedTables map[string]bool
	Incomplete             bool
	IncompleteReason       string
}

// MapTxRefsOutput ánh xạ kết quả CheckTxAndReferences sang report.Finding và report.CoverageGap song ngữ en/vi.
func MapTxRefsOutput(lang string, out application.CheckTxRefsOutput) MappedTxRefsResult {
	res := MappedTxRefsResult{
		Findings:               make([]report.Finding, 0, len(out.TxViolations)+len(out.StaleRefResult.Violations)+len(out.StaleRefResult.RollingDeployAdvisories)+len(out.ParseFailures)),
		CoverageGaps:           make([]report.CoverageGap, 0, len(out.RunnerTxClosedNotes)+len(out.StaleRefResult.DynamicRefGaps)),
		KnownPartitionedTables: out.KnownPartitionedTables,
		Incomplete:             out.Incomplete,
	}
	for _, tv := range out.TxViolations {
		res.Findings = append(res.Findings, mapTxViolationFinding(tv, out.OutOfBandDir, lang))
	}
	for _, note := range out.RunnerTxClosedNotes {
		res.CoverageGaps = append(res.CoverageGaps, report.CoverageGap{
			Category:  "manualTxControl",
			RuleID:    RuleIDTxSafety,
			Location:  report.Location{File: note.File, StartLine: note.Line},
			Construct: "explicit_commit_in_runner_tx",
			Detail:    domain.BuildRunnerTxClosedNoteHint(note, lang),
		})
	}
	for _, sv := range out.StaleRefResult.Violations {
		res.Findings = append(res.Findings, mapStaleRefViolationFinding(sv, lang))
	}
	for _, adv := range out.StaleRefResult.RollingDeployAdvisories {
		res.Findings = append(res.Findings, mapRollingDeployAdvisoryFinding(adv, lang))
	}
	for _, gap := range out.StaleRefResult.DynamicRefGaps {
		res.CoverageGaps = append(res.CoverageGaps, mapDynamicRefGap(gap, lang))
	}
	reasons := append([]string(nil), out.IncompleteReasons...)
	for _, pf := range out.ParseFailures {
		res.Incomplete = true
		res.Findings = append(res.Findings, mapTxParseFailureFinding(pf, lang))
		reasons = append(reasons, fmt.Sprintf("SQL parse failure [%s] in %s", pf.Category, pf.File))
	}
	if res.Incomplete {
		res.IncompleteReason = joinUniqueNonEmpty(reasons)
		if res.IncompleteReason == "" {
			res.IncompleteReason = "tx-and-refs verification incomplete"
		}
	}
	return res
}

func mapTxViolationFinding(tv application.TxFileViolation, oobDir, lang string) report.Finding {
	v := tv.Violation
	hint := domain.BuildTxSafeFixHint(v, domain.TxFixHintContext{
		OutOfBandDir: oobDir, StepTag: tv.StepTag, Lang: lang,
	})
	return report.Finding{
		RuleID:   RuleIDTxSafety,
		Group:    "db",
		Severity: report.SeverityError,
		Mode:     "blocking",
		Location: report.Location{File: v.File, StartLine: v.Line, EndLine: v.Line, Column: v.Column},
		TargetObject: &report.TargetObject{
			Schema:    v.Schema,
			Table:     v.Table,
			Operation: string(v.Kind),
		},
		Message:     formatTxViolationMessage(v, lang),
		SafeFixHint: hint,
		DocsURL:     DocsURLTxSafety,
	}
}

func formatTxViolationMessage(v domain.TxViolation, lang string) string {
	isVI := strings.EqualFold(strings.TrimSpace(lang), "vi")
	target := v.Schema + "." + v.Table
	if v.Table == "" {
		target = v.ObjectName
	}
	switch v.Kind {
	case domain.TxViolationPartitionedConcurrently:
		if isVI {
			return fmt.Sprintf("PostgreSQL cấm chạy CREATE INDEX CONCURRENTLY trực tiếp trên bảng cha phân vùng %q.", target)
		}
		return fmt.Sprintf("PostgreSQL forbids CREATE INDEX CONCURRENTLY directly on partitioned parent table %q.", target)
	case domain.TxViolationUnsafeAddEnumValue:
		if isVI {
			return fmt.Sprintf("Giá trị mới từ ALTER TYPE %q ADD VALUE được sử dụng ngay trong cùng giao dịch trước khi COMMIT.", v.Schema+"."+v.ObjectName)
		}
		return fmt.Sprintf("New enum value from ALTER TYPE %q ADD VALUE is referenced inside the same transaction before COMMIT.", v.Schema+"."+v.ObjectName)
	default:
		if isVI {
			return fmt.Sprintf("Lệnh %s trên %q không thể chạy bên trong khối giao dịch (hoặc multi-statement batch).", v.Kind, target)
		}
		return fmt.Sprintf("Statement %s on %q cannot execute inside a transaction block (or multi-statement batch).", v.Kind, target)
	}
}

func mapStaleRefViolationFinding(sv domain.StaleRefViolation, lang string) report.Finding {
	isVI := strings.EqualFold(strings.TrimSpace(lang), "vi")
	target := sv.Schema + "." + sv.OldTable
	if sv.OldColumn != "" {
		target += "." + sv.OldColumn
	}
	msg := fmt.Sprintf("Stale %s reference %q still depends on %s target %q.", sv.Source, sv.ReferencingObject, sv.ChangeKind, target)
	hint := "Remove or update every remaining reference in application code, Drizzle schema, and snapshots, and split destructive DROP/RENAME into a 2-phase expand-and-contract deployment."
	if isVI {
		msg = fmt.Sprintf("Tham chiếu tồn đọng từ %s (%q) vẫn trỏ tới đối tượng %s %q.", sv.Source, sv.ReferencingObject, sv.ChangeKind, target)
		hint = "Cập nhật hoặc gỡ toàn bộ tham chiếu tồn đọng trong mã ứng dụng, schema Drizzle và snapshot; tách thao tác DROP/RENAME thành triển khai cuốn chiếu 2 pha (expand-and-contract)."
	}
	return report.Finding{
		RuleID:   RuleIDStaleRef,
		Group:    "db",
		Severity: report.SeverityError,
		Mode:     "blocking",
		Location: report.Location{File: sv.File, StartLine: sv.Line, EndLine: sv.Line, Column: sv.Column},
		TargetObject: &report.TargetObject{
			Schema:    sv.Schema,
			Table:     sv.OldTable,
			Operation: string(sv.ChangeKind),
		},
		Message:     msg,
		SafeFixHint: hint,
		DocsURL:     DocsURLStaleRef,
	}
}

func mapRollingDeployAdvisoryFinding(adv domain.RollingDeployAdvisory, lang string) report.Finding {
	isVI := strings.EqualFold(strings.TrimSpace(lang), "vi")
	target := adv.Schema + "." + adv.OldTable
	if adv.OldColumn != "" {
		target += "." + adv.OldColumn
	}
	msg := fmt.Sprintf("Destructive %s on %q has no static references remaining, but rolling deployments may still run older app versions reading the old schema.", adv.ChangeKind, target)
	hint := "Follow 2-phase expand-and-contract: deploy application code that stops reading/writing the old object first, then run DROP/RENAME in a follow-up migration."
	if isVI {
		msg = fmt.Sprintf("Thao tác %s trên %q đã sạch tham chiếu tĩnh, nhưng khi triển khai cuốn chiếu phiên bản ứng dụng cũ vẫn có thể đọc lược đồ cũ.", adv.ChangeKind, target)
		hint = "Áp dụng quy trình 2 pha expand-and-contract: phát hành mã ứng dụng ngừng đọc/ghi đối tượng cũ trước, rồi mới chạy migration DROP/RENAME ở pha sau."
	}
	return report.Finding{
		RuleID:   RuleIDStaleRef,
		Group:    "db",
		Severity: report.SeverityWarning,
		Mode:     "advisory",
		Location: report.Location{File: adv.File, StartLine: adv.Line, EndLine: adv.Line, Column: adv.Column},
		TargetObject: &report.TargetObject{
			Schema:    adv.Schema,
			Table:     adv.OldTable,
			Operation: string(adv.ChangeKind),
		},
		Message:     msg,
		SafeFixHint: hint,
		DocsURL:     DocsURLStaleRef,
	}
}

func mapDynamicRefGap(gap domain.DomainDynamicRefGap, lang string) report.CoverageGap {
	detail := fmt.Sprintf("Dynamic query construct %q touches affected table %q; static reference analysis cannot prove column safety.", gap.Construct, gap.Table)
	if strings.EqualFold(strings.TrimSpace(lang), "vi") {
		detail = fmt.Sprintf("Biểu thức truy vấn động %q chạm bảng chịu tác động %q; quét tĩnh không thể chứng minh an toàn cột.", gap.Construct, gap.Table)
	}
	return report.CoverageGap{
		Category:  gap.Category,
		RuleID:    RuleIDStaleRef,
		Location:  report.Location{File: gap.File, StartLine: gap.Line, Column: gap.Column},
		Construct: gap.Construct,
		Detail:    detail,
	}
}

func mapTxParseFailureFinding(pf application.SQLParseFailure, lang string) report.Finding {
	msg := fmt.Sprintf("SQL syntax parse failure [%s] in %q during tx-and-refs check (raw SQL redacted).", pf.Category, pf.File)
	hint := "Fix the PostgreSQL syntax error in the SQL file and re-run nilgate."
	if strings.EqualFold(strings.TrimSpace(lang), "vi") {
		msg = fmt.Sprintf("Lỗi cú pháp SQL [%s] tại %q khi kiểm tra giao dịch/tham chiếu (đã ẩn nội dung gốc).", pf.Category, pf.File)
		hint = "Sửa lỗi cú pháp PostgreSQL trong tệp SQL rồi chạy lại nilgate."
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

func joinUniqueNonEmpty(items []string) string {
	seen := make(map[string]bool, len(items))
	var out []string
	for _, s := range items {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return strings.Join(out, "; ")
}
