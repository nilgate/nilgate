package report

import (
	"fmt"
	"strings"
)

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
		loc := formatMarkdownLocation(g.Location)
		construct := EscapeMarkdown(g.Construct)
		if construct == "" {
			construct = "—"
		}
		fmt.Fprintf(b, "| `%s` | `%s` | `%s` | %s | %s |\n",
			escapeMarkdownCodeSpan(g.Category),
			escapeMarkdownCodeSpan(g.RuleID),
			loc,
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
	file := escapeMarkdownCodeSpan(loc.File)
	if loc.StartLine > 0 {
		return fmt.Sprintf("%s:%d", file, loc.StartLine)
	}
	return file
}

// writeTextDetails kết xuất tóm tắt an toàn ANSI cho CoverageGaps và NewSuppressions trên kênh text.
func writeTextDetails(b *strings.Builder, rep *EvidenceReport, vi bool) {
	for _, g := range rep.CoverageGaps {
		loc := formatTextLocation(g.Location)
		if vi {
			fmt.Fprintf(b, "  [GIỚI HẠN PHỦ:%s] %s (%s): %s\n", StripANSI(g.Category), StripANSI(g.RuleID), loc, StripANSI(g.Detail))
		} else {
			fmt.Fprintf(b, "  [COVERAGE_GAP:%s] %s (%s): %s\n", StripANSI(g.Category), StripANSI(g.RuleID), loc, StripANSI(g.Detail))
		}
	}
	for _, s := range rep.NewSuppressions {
		loc := formatTextLocation(s.Location)
		if vi {
			fmt.Fprintf(b, "  [MIỄN TRỪ:%s] %s (%s): %s\n", StripANSI(s.State), StripANSI(s.RuleID), loc, StripANSI(s.Reason))
		} else {
			fmt.Fprintf(b, "  [SUPPRESSION:%s] %s (%s): %s\n", StripANSI(s.State), StripANSI(s.RuleID), loc, StripANSI(s.Reason))
		}
	}
}

func formatTextLocation(loc Location) string {
	file := StripANSI(loc.File)
	if loc.StartLine > 0 {
		return fmt.Sprintf("%s:%d", file, loc.StartLine)
	}
	return file
}
