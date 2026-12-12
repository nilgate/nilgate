// Package presentation ánh xạ kết quả kiểm tra đồ thị migration và lỗi parse SQL sang DTO report.Finding.
package presentation

import (
	"context"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
	"github.com/nilgate/nilgate/internal/pgparse"
	"github.com/nilgate/nilgate/internal/report"
)

const (
	// RuleIDGraphIntegrity là mã quy tắc toàn vẹn đồ thị migration Drizzle (04-sdd §3).
	RuleIDGraphIntegrity = "NG-DB-DRZ-001"
	// DocsURLGraphIntegrity là liên kết tài liệu cho NG-DB-DRZ-001.
	DocsURLGraphIntegrity = "https://nilgate.ap.vn/docs/rules/ng-db-drz-001"
	// RuleIDHistoryImmutable là mã quy tắc bất biến lịch sử migration baseline (04-sdd §3 / BR-057).
	RuleIDHistoryImmutable = "NG-DB-DRZ-004"
	// DocsURLHistoryImmutable là liên kết tài liệu cho NG-DB-DRZ-004.
	DocsURLHistoryImmutable = "https://nilgate.ap.vn/docs/rules/ng-db-drz-004"
)

// MappedResult gom danh sách Finding và trạng thái INCOMPLETE để plugin nhóm db trả về Gate Engine.
type MappedResult struct {
	Findings         []report.Finding
	Incomplete       bool
	IncompleteReason string
}

// MapVerifyOutput ánh xạ kết quả VerifyMigrationGraph sang report.Finding và quét cú pháp SQL mục tiêu.
func MapVerifyOutput(ctx context.Context, workDir, lang string, out application.VerifyGraphOutput) MappedResult {
	res := MappedResult{
		Findings:   make([]report.Finding, 0, len(out.GraphResult.Violations)+len(out.HistoryViolations)+len(out.IncompleteDiagnostics)),
		Incomplete: out.Incomplete,
	}
	var reasons []string

	for _, v := range out.GraphResult.Violations {
		res.Findings = append(res.Findings, mapGraphViolation(v, lang))
	}
	for _, hv := range out.HistoryViolations {
		res.Findings = append(res.Findings, mapHistoryViolation(hv, lang))
	}
	for _, diag := range out.IncompleteDiagnostics {
		res.Incomplete = true
		if f, ok := mapMetadataDiagnosticFinding(diag, lang); ok {
			res.Findings = append(res.Findings, f)
		}
		reasons = append(reasons, formatMetadataIncompleteReason(diag, lang))
	}

	sqlTargets := mergeUniqueTargets(out.DDLScanTargets, out.OutOfBandTargets)
	sqlFindings, sqlIncomplete, sqlReasons := scanSQLTargetSyntax(ctx, workDir, lang, sqlTargets)
	res.Findings = append(res.Findings, sqlFindings...)
	if sqlIncomplete {
		res.Incomplete = true
		reasons = append(reasons, sqlReasons...)
	}

	if res.Incomplete {
		res.IncompleteReason = strings.Join(dedupeStrings(reasons), "; ")
		if res.IncompleteReason == "" {
			res.IncompleteReason = defaultIncompleteReason(lang)
		}
	}
	return res
}

func mapGraphViolation(v domain.GraphViolation, lang string) report.Finding {
	loc := report.Location{File: v.ArtifactFile}
	if loc.File != "" {
		loc.StartLine = 1
		loc.EndLine = 1
	}
	return report.Finding{
		RuleID:   RuleIDGraphIntegrity,
		Group:    "db",
		Severity: report.SeverityError,
		Location: loc,
		TargetObject: &report.TargetObject{
			Operation: string(v.Kind),
		},
		Message:     formatGraphViolationMessage(v, lang),
		SafeFixHint: formatGraphViolationFixHint(v.Kind, lang),
		DocsURL:     DocsURLGraphIntegrity,
	}
}

func mapHistoryViolation(hv domain.HistoryViolation, lang string) report.Finding {
	loc := report.Location{File: hv.ArtifactFile}
	if loc.File != "" {
		loc.StartLine = 1
		loc.EndLine = 1
	}
	return report.Finding{
		RuleID:   RuleIDHistoryImmutable,
		Group:    "db",
		Severity: report.SeverityError,
		Location: loc,
		TargetObject: &report.TargetObject{
			Operation: string(hv.Kind),
		},
		Message:     formatHistoryViolationMessage(hv, lang),
		SafeFixHint: formatHistoryViolationFixHint(hv.Kind, lang),
		DocsURL:     DocsURLHistoryImmutable,
	}
}

func mapMetadataDiagnosticFinding(diag application.MetadataDiagnostic, lang string) (report.Finding, bool) {
	safeKind := sanitizeMetadataKind(diag.Kind)
	switch safeKind {
	case application.ReasonUnsupportedSnapshotVersion, application.ReasonInvalidJSON, application.ReasonUnsupportedORMProfile:
		loc := report.Location{File: diag.File}
		if loc.File != "" {
			loc.StartLine = 1
			loc.EndLine = 1
		}
		return report.Finding{
			RuleID:   pgparse.RuleIDParseError,
			Group:    "db",
			Severity: report.SeverityError,
			Location: loc,
			TargetObject: &report.TargetObject{
				Operation: string(safeKind),
			},
			Message:     formatMetadataMessage(diag, lang),
			SafeFixHint: formatMetadataFixHint(safeKind, lang),
			DocsURL:     pgparse.DocsURLParseError,
		}, true
	default:
		return report.Finding{}, false
	}
}

func mergeUniqueTargets(first, second []string) []string {
	seen := make(map[string]bool, len(first)+len(second))
	out := make([]string, 0, len(first)+len(second))
	for _, list := range [][]string{first, second} {
		for _, item := range list {
			if item == "" || seen[item] {
				continue
			}
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func dedupeStrings(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, s := range items {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
