package application

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/domain"
)

// RunAuxiliaryLockLinter điều phối tẩy chỉ thị ngoại lai, chạy Squawk cô lập và chuẩn hóa sang NG-DB-SQK-*.
type RunAuxiliaryLockLinter struct {
	port LockLinterPort
}

// NewRunAuxiliaryLockLinter khởi tạo use case RunAuxiliaryLockLinter với cổng hạ tầng tương ứng.
func NewRunAuxiliaryLockLinter(port LockLinterPort) *RunAuxiliaryLockLinter {
	return &RunAuxiliaryLockLinter{port: port}
}

// Execute thực thi kiểm tra khóa bảng phụ trợ tuân thủ BR-005, BR-012, BR-026 và BR-035.
func (uc *RunAuxiliaryLockLinter) Execute(ctx context.Context, in RunLockLinterInput) RunLockLinterOutput {
	out := RunLockLinterOutput{NonDrizzleProfile: strings.TrimSpace(in.NonDrizzleProfile)}
	if ctx != nil && ctx.Err() != nil {
		out.Incomplete, out.IncompleteReason = true, "lock-linter verification cancelled"
		return out
	}
	if !in.Enabled || len(in.TargetFiles) == 0 {
		return out
	}
	if uc.port == nil {
		out.Incomplete, out.IncompleteReason = true, "lock-linter port is nil"
		return out
	}

	sanitizedFiles, sqlByFile, scrubbedTotal, ok := uc.prepareSanitizedFiles(ctx, in.TargetFiles, &out)
	out.ScrubbedCount = scrubbedTotal
	if !ok || len(sanitizedFiles) == 0 {
		return out
	}

	runRes, err := uc.port.RunSquawk(ctx, sanitizedFiles)
	if err != nil {
		out.Err = err
		return out
	}
	if runRes.MissingBinary {
		out.Incomplete, out.IncompleteReason = true, "auxiliary lock-linter binary (squawk v2.75.0) is missing"
		return out
	}
	if runRes.TimedOut {
		out.Incomplete, out.IncompleteReason = true, "auxiliary lock-linter timed out"
		return out
	}

	out.Findings = uc.normalizeIssues(runRes.Issues, in.ExplicitPolicyRules, sqlByFile)
	return out
}

func (uc *RunAuxiliaryLockLinter) prepareSanitizedFiles(
	ctx context.Context, paths []string, out *RunLockLinterOutput,
) ([]SanitizedSQLFile, map[string]string, int, bool) {
	sorted := dedupSortedPaths(paths)
	files := make([]SanitizedSQLFile, 0, len(sorted))
	sqlByFile := make(map[string]string, len(sorted))
	scrubbedTotal := 0

	for _, rel := range sorted {
		raw, err := uc.port.ReadSQLFile(ctx, rel)
		if err != nil {
			out.Incomplete, out.IncompleteReason = true, "failed to read sql file for lock-linter"
			return nil, nil, scrubbedTotal, false
		}
		scrub, err := domain.ScrubForeignDirectives(raw)
		if err != nil {
			out.Incomplete, out.IncompleteReason = true, "failed to scrub foreign directives from sql file"
			return nil, nil, scrubbedTotal, false
		}
		scrubbedTotal += scrub.ScrubbedCount
		files = append(files, SanitizedSQLFile{RelPath: rel, SanitizedSQL: scrub.SanitizedSQL})
		sqlByFile[rel] = string(scrub.SanitizedSQL)
	}
	return files, sqlByFile, scrubbedTotal, true
}

func (uc *RunAuxiliaryLockLinter) normalizeIssues(
	issues []RawLintIssue, explicitRules map[string]bool, sqlByFile map[string]string,
) []LockLintFinding {
	seen := make(map[string]bool, len(issues))
	targetsCache := make(map[string][]TargetLineSpan)
	var findings []LockLintFinding

	for _, iss := range issues {
		spec, ok := domain.LookupSquawkRule(iss.RuleName)
		if !ok || !domain.IsRuleEnabledForPolicy(spec, explicitRules) {
			continue
		}
		dedupKey := spec.RuleID + "|" + iss.File + "|" + strconv.Itoa(iss.StartLine)
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		spans, cached := targetsCache[iss.File]
		if !cached {
			spans = uc.port.ExtractTargets(sqlByFile[iss.File])
			targetsCache[iss.File] = spans
		}
		schema, table, op := matchSpanForLine(spans, iss.StartLine)
		findings = append(findings, LockLintFinding{
			Spec: spec, File: iss.File,
			StartLine: iss.StartLine, EndLine: iss.EndLine, Column: iss.Column,
			Schema: schema, Table: table, Operation: op,
		})
	}

	slices.SortFunc(findings, func(a, b LockLintFinding) int {
		return cmp.Or(
			cmp.Compare(a.File, b.File),
			cmp.Compare(a.StartLine, b.StartLine),
			cmp.Compare(a.Spec.RuleID, b.Spec.RuleID),
		)
	})
	return findings
}

func matchSpanForLine(spans []TargetLineSpan, line int) (string, string, string) {
	for _, s := range spans {
		if line >= s.StartLine && line <= s.EndLine {
			return s.Schema, s.Table, s.Operation
		}
	}
	return "", "", ""
}

func dedupSortedPaths(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		clean := strings.TrimSpace(p)
		if clean != "" && !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	slices.Sort(out)
	return out
}
