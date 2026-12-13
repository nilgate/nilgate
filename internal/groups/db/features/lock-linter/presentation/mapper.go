package presentation

import (
	"fmt"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/application"
	"github.com/nilgate/nilgate/internal/report"
)

// MappedLockLinterResult gom Finding, CoverageGap, trạng thái INCOMPLETE và lỗi hệ thống của lock-linter.
type MappedLockLinterResult struct {
	Findings         []report.Finding
	CoverageGaps     []report.CoverageGap
	Incomplete       bool
	IncompleteReason string
	Err              error
}

// MapLockLinterOutput ánh xạ đầu ra RunAuxiliaryLockLinter sang report.Finding và report.CoverageGap song ngữ en/vi.
func MapLockLinterOutput(lang string, out application.RunLockLinterOutput) MappedLockLinterResult {
	isVI := strings.EqualFold(strings.TrimSpace(lang), "vi")
	res := MappedLockLinterResult{
		Findings:         make([]report.Finding, 0, len(out.Findings)),
		Incomplete:       out.Incomplete,
		IncompleteReason: out.IncompleteReason,
		Err:              out.Err,
	}
	pctx := PartitionHintContext{
		KnownPartitionedTables: out.KnownPartitionedTables,
		OutOfBandDir:           out.OutOfBandDir,
		FileStepTags:           out.FileStepTags,
	}
	for _, item := range out.Findings {
		msg, hint := item.Spec.MessageEN, item.Spec.SafeFixHintEN
		if isVI {
			msg, hint = item.Spec.MessageVI, item.Spec.SafeFixHintVI
		}
		hint = OverridePartitionedIndexHint(item, hint, lang, pctx)
		var target *report.TargetObject
		if item.Table != "" || item.Operation != "" {
			target = &report.TargetObject{
				Schema:    item.Schema,
				Table:     item.Table,
				Operation: item.Operation,
			}
		}
		res.Findings = append(res.Findings, report.Finding{
			RuleID:   item.Spec.RuleID,
			Group:    "db",
			Severity: report.SeverityWarning,
			Mode:     "advisory",
			Location: report.Location{
				File:      item.File,
				StartLine: item.StartLine,
				EndLine:   item.EndLine,
				Column:    item.Column,
			},
			TargetObject: target,
			Message:      msg,
			SafeFixHint:  hint,
			DocsURL:      item.Spec.DocsURL,
		})
	}
	if out.NonDrizzleProfile != "" {
		detail := fmt.Sprintf("Non-Drizzle migration layout (%s) detected: Drizzle metadata rules (NG-DB-DRZ-001, NG-DB-DRZ-003) are not applicable; SQL lock and transaction rules remain active.", out.NonDrizzleProfile)
		if isVI {
			detail = fmt.Sprintf("Phát hiện bố cục migration phi-Drizzle (%s): các quy tắc siêu dữ liệu Drizzle (NG-DB-DRZ-001, NG-DB-DRZ-003) không áp dụng; quy tắc khóa bảng và giao dịch SQL vẫn hoạt động đầy đủ.", out.NonDrizzleProfile)
		}
		res.CoverageGaps = append(res.CoverageGaps, report.CoverageGap{
			Category:  "nonDrizzleLayout",
			RuleID:    "NG-DB-DRZ-001",
			Construct: out.NonDrizzleProfile,
			Detail:    detail,
		})
	}
	return res
}
