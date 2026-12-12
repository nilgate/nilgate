package report

import (
	"fmt"
	"strings"
)

type reportCounts struct {
	blocking            int
	advisory            int
	suppressed          int
	pendingSuppressions int
	coverageGaps        int
}

func countReport(rep *EvidenceReport) reportCounts {
	var c reportCounts
	pendingFindings := 0
	for _, f := range rep.Findings {
		switch {
		case f.Suppressed:
			c.suppressed++
		case strings.EqualFold(f.Mode, "blocking"):
			c.blocking++
			if strings.EqualFold(f.SuppressionState, "pending") {
				pendingFindings++
			}
		default:
			c.advisory++
			if strings.EqualFold(f.SuppressionState, "pending") {
				pendingFindings++
			}
		}
	}
	for _, s := range rep.NewSuppressions {
		if strings.EqualFold(s.State, "pending") {
			c.pendingSuppressions++
		}
	}
	if c.pendingSuppressions == 0 && pendingFindings > 0 {
		c.pendingSuppressions = pendingFindings
	}
	c.coverageGaps = len(rep.CoverageGaps)
	return c
}

func formatSummaryCounts(c reportCounts, vi bool) string {
	if vi {
		parts := []string{fmt.Sprintf("%d chặn, %d khuyến nghị", c.blocking, c.advisory)}
		if c.suppressed > 0 {
			parts = append(parts, fmt.Sprintf("%d miễn trừ", c.suppressed))
		}
		if c.pendingSuppressions > 0 {
			parts = append(parts, fmt.Sprintf("%d miễn trừ chờ duyệt", c.pendingSuppressions))
		}
		if c.coverageGaps > 0 {
			parts = append(parts, fmt.Sprintf("%d giới hạn phủ", c.coverageGaps))
		}
		return strings.Join(parts, ", ")
	}
	parts := []string{fmt.Sprintf("%d blocking, %d advisory", c.blocking, c.advisory)}
	if c.suppressed > 0 {
		parts = append(parts, fmt.Sprintf("%d suppressed", c.suppressed))
	}
	if c.pendingSuppressions > 0 {
		parts = append(parts, pluralCount(c.pendingSuppressions, "pending suppression", "pending suppressions"))
	}
	if c.coverageGaps > 0 {
		parts = append(parts, pluralCount(c.coverageGaps, "coverage gap", "coverage gaps"))
	}
	return strings.Join(parts, ", ")
}

func pluralCount(n int, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, singular)
	}
	return fmt.Sprintf("%d %s", n, plural)
}

func shortPolicyDigest(digest string) string {
	clean := sanitizeTextLine(digest)
	const prefix = "sha256:"
	if strings.HasPrefix(clean, prefix) && len(clean) > len(prefix)+12 {
		return clean[:len(prefix)+12]
	}
	return clean
}

func formatGroupsLabel(groups []string) string {
	clean := make([]string, 0, len(groups))
	for _, g := range groups {
		if s := sanitizeTextLine(strings.TrimSpace(g)); s != "" {
			clean = append(clean, s)
		}
	}
	if len(clean) == 0 {
		return "check"
	}
	return strings.Join(clean, ",")
}

func formatTargetObject(target *TargetObject) string {
	if target == nil {
		return ""
	}
	obj := target.Table
	switch {
	case target.Schema != "" && target.Table != "":
		obj = target.Schema + "." + target.Table
	case target.Schema != "":
		obj = target.Schema
	}
	if obj != "" && target.Operation != "" {
		return fmt.Sprintf("%s (%s)", obj, target.Operation)
	}
	if obj != "" {
		return obj
	}
	return target.Operation
}

func formatFindingNote(f Finding, vi bool) string {
	if f.Suppressed {
		if vi {
			if f.SuppressionReason != "" {
				return "[SUPPRESSED] Đã miễn trừ: " + f.SuppressionReason
			}
			return "[SUPPRESSED] Đã miễn trừ"
		}
		if f.SuppressionReason != "" {
			return "[SUPPRESSED] " + f.SuppressionReason
		}
		return "[SUPPRESSED]"
	}
	if !strings.EqualFold(f.SuppressionState, "pending") {
		return ""
	}
	if vi {
		if f.SuppressionReason != "" {
			return fmt.Sprintf("[PENDING] Miễn trừ nilgate-ignore mới trong PR đang chờ duyệt (%s).", f.SuppressionReason)
		}
		return "[PENDING] Miễn trừ nilgate-ignore mới trong PR đang chờ duyệt."
	}
	if f.SuppressionReason != "" {
		return fmt.Sprintf("[PENDING] Inline nilgate-ignore is new in PR and requires trusted approval (%s).", f.SuppressionReason)
	}
	return "[PENDING] Inline nilgate-ignore is new in PR and requires trusted approval."
}

// writeMarkdownDetails kết xuất các khối <details> cho CoverageGaps và NewSuppressions (đã thoát EscapeMarkdown).
func writeMarkdownDetails(b *strings.Builder, rep *EvidenceReport, vi bool) {
	if len(rep.CoverageGaps) > 0 {
		writeMarkdownCoverageGaps(b, rep.CoverageGaps, vi)
	}
	if len(rep.NewSuppressions) > 0 {
		writeMarkdownNewSuppressions(b, rep.NewSuppressions, vi)
	}
}

func writeMarkdownCoverageGaps(b *strings.Builder, gaps []CoverageGap, vi bool) {
	b.WriteString("\n<details>\n")
	if vi {
		fmt.Fprintf(b, "<summary>Giới hạn phủ (%d)</summary>\n\n", len(gaps))
		b.WriteString("| Phân loại | Quy tắc | Vị trí | Cấu trúc | Chi tiết |\n")
	} else {
		fmt.Fprintf(b, "<summary>Coverage gaps (%d)</summary>\n\n", len(gaps))
		b.WriteString("| Category | Rule | Location | Construct | Detail |\n")
	}
	b.WriteString("|---|---|---|---|---|\n")
	for _, g := range gaps {
		construct := EscapeMarkdown(g.Construct)
		if construct == "" {
			construct = "—"
		}
		fmt.Fprintf(b, "| `%s` | `%s` | `%s` | %s | %s |\n",
			escapeMarkdownCodeSpan(g.Category),
			escapeMarkdownCodeSpan(g.RuleID),
			formatMarkdownLocation(g.Location),
			construct,
			EscapeMarkdown(g.Detail),
		)
	}
	b.WriteString("\n</details>\n")
}

func writeMarkdownNewSuppressions(b *strings.Builder, sups []NewSuppression, vi bool) {
	b.WriteString("\n<details>\n")
	if vi {
		fmt.Fprintf(b, "<summary>Miễn trừ mới trong PR (%d)</summary>\n\n", len(sups))
		b.WriteString("| Quy tắc | Vị trí | Trạng thái | Lý do | Người duyệt |\n")
	} else {
		fmt.Fprintf(b, "<summary>New PR suppressions (%d)</summary>\n\n", len(sups))
		b.WriteString("| Rule | Location | State | Reason | Approved By |\n")
	}
	b.WriteString("|---|---|---|---|---|\n")
	for _, s := range sups {
		approver := EscapeMarkdown(s.ApprovedBy)
		if approver == "" {
			approver = "—"
		}
		fmt.Fprintf(b, "| `%s` | `%s` | `%s` | %s | %s |\n",
			escapeMarkdownCodeSpan(s.RuleID),
			formatMarkdownLocation(s.Location),
			escapeMarkdownCodeSpan(s.State),
			EscapeMarkdown(s.Reason),
			approver,
		)
	}
	b.WriteString("\n</details>\n")
}

// escapeMarkdownCodeSpan ngăn ký tự backtick đóng sớm ô code-span (`...`) trong bảng GFM.
func escapeMarkdownCodeSpan(s string) string {
	return strings.ReplaceAll(EscapeMarkdown(s), "\\`", "'")
}

func formatMarkdownLocation(loc Location) string {
	return appendLineColumn(escapeMarkdownCodeSpan(loc.File), loc)
}

func formatTextLocation(loc Location) string {
	return appendLineColumn(sanitizeTextLine(loc.File), loc)
}

func appendLineColumn(file string, loc Location) string {
	if loc.StartLine > 0 && loc.Column > 0 {
		return fmt.Sprintf("%s:%d:%d", file, loc.StartLine, loc.Column)
	}
	if loc.StartLine > 0 {
		return fmt.Sprintf("%s:%d", file, loc.StartLine)
	}
	return file
}

var singleLineReplacer = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\t", " ")

func sanitizeTextLine(s string) string {
	return singleLineReplacer.Replace(StripANSI(s))
}
