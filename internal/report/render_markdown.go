package report

import (
	"fmt"
	"strings"
)

const maxDirectMarkdownFindings = 10

// RenderMarkdown kết xuất bình luận PR đã thoát ký tự an toàn (EN mặc định, hỗ trợ --lang vi),
// giữ dấu neo monorepo (<!-- nilgate-report:id=<hash> -->) và thu gọn <details> khi > 10 phát hiện.
func RenderMarkdown(rep *EvidenceReport, lang, targetKey string) string {
	if rep == nil {
		return ""
	}
	vi := strings.EqualFold(lang, "vi")
	var b strings.Builder

	fmt.Fprintf(&b, "<!-- nilgate-report:id=%s -->\n", TargetMarkerHash(targetKey))
	writeMarkdownHeader(&b, rep, vi)

	if len(rep.Findings) == 0 {
		b.WriteString("\n")
		if vi {
			b.WriteString("Không ghi nhận phát hiện nào.\n")
		} else {
			b.WriteString("No findings reported.\n")
		}
		writeMarkdownDetails(&b, rep, vi)
		return b.String()
	}

	direct := rep.Findings
	var remaining []Finding
	if len(rep.Findings) > maxDirectMarkdownFindings {
		direct = rep.Findings[:maxDirectMarkdownFindings]
		remaining = rep.Findings[maxDirectMarkdownFindings:]
	}

	b.WriteString("\n")
	writeMarkdownFindingsTable(&b, direct, vi)
	if len(remaining) > 0 {
		b.WriteString("\n<details>\n")
		if vi {
			fmt.Fprintf(&b, "<summary>Phát hiện còn lại (%d)</summary>\n\n", len(remaining))
		} else {
			fmt.Fprintf(&b, "<summary>Remaining findings (%d)</summary>\n\n", len(remaining))
		}
		writeMarkdownFindingsTable(&b, remaining, vi)
		b.WriteString("\n</details>\n")
	}
	writeMarkdownDetails(&b, rep, vi)
	return b.String()
}

func writeMarkdownHeader(b *strings.Builder, rep *EvidenceReport, vi bool) {
	status := EscapeMarkdown(string(rep.Status))
	source := escapeMarkdownCodeSpan(rep.PolicySource)
	digest := escapeMarkdownCodeSpan(shortPolicyDigest(rep.PolicyDigest))
	counts := formatSummaryCounts(countReport(rep), vi)
	if vi {
		fmt.Fprintf(b, "### [%s] nilgate — Báo cáo kiểm chứng\n\n", status)
		fmt.Fprintf(b, "Chính sách: `%s` (`%s`) · Mã thoát: `%d` · Tóm tắt: %s\n", source, digest, rep.ExitCode, counts)
	} else {
		fmt.Fprintf(b, "### [%s] nilgate — Verification Report\n\n", status)
		fmt.Fprintf(b, "Policy: `%s` (`%s`) · Exit code: `%d` · Summary: %s\n", source, digest, rep.ExitCode, counts)
	}
	if rep.IncompleteReason == "" {
		return
	}
	if vi {
		fmt.Fprintf(b, "\n> **Lý do chưa hoàn tất (`INCOMPLETE`):** %s\n", EscapeMarkdown(rep.IncompleteReason))
	} else {
		fmt.Fprintf(b, "\n> **Incomplete:** %s\n", EscapeMarkdown(rep.IncompleteReason))
	}
}

func writeMarkdownFindingsTable(b *strings.Builder, findings []Finding, vi bool) {
	if vi {
		b.WriteString("| Trạng thái | Quy tắc | Vị trí | Chi tiết & Gợi ý sửa an toàn |\n")
	} else {
		b.WriteString("| Status | Rule | Location | Summary & Safe Fix |\n")
	}
	b.WriteString("|---|---|---|---|\n")
	for _, f := range findings {
		writeMarkdownFindingRow(b, f, vi)
	}
}

func writeMarkdownFindingRow(b *strings.Builder, f Finding, vi bool) {
	sevLabel, _ := findingSeverityBadge(f)
	statusCell := fmt.Sprintf("`%s` `%s`", strings.TrimSpace(sevLabel), escapeMarkdownCodeSpan(findingModeBadge(f)))
	ruleCell := formatMarkdownRuleCell(f.RuleID, f.DocsURL)
	locCell := "—"
	if loc := formatMarkdownLocation(f.Location); loc != "" {
		locCell = fmt.Sprintf("`%s`", loc)
	}
	fmt.Fprintf(b, "| %s | %s | %s | %s |\n", statusCell, ruleCell, locCell, formatMarkdownSummaryCell(f, vi))
}

func formatMarkdownRuleCell(ruleID, docsURL string) string {
	safeRule := escapeMarkdownCodeSpan(ruleID)
	if isSafeDocsURL(docsURL) {
		return fmt.Sprintf("[`%s`](%s)", safeRule, docsURL)
	}
	return fmt.Sprintf("`%s`", safeRule)
}

func formatMarkdownSummaryCell(f Finding, vi bool) string {
	parts := make([]string, 0, 5)
	if target := formatTargetObject(f.TargetObject); target != "" {
		parts = append(parts, "**target:** "+EscapeMarkdown(target))
	}
	parts = append(parts, "**why:** "+EscapeMarkdown(f.Message))
	if f.ImpactEstimate != "" {
		parts = append(parts, "**impact:** "+EscapeMarkdown(f.ImpactEstimate))
	}
	if f.SafeFixHint != "" {
		parts = append(parts, "**fix:** "+EscapeMarkdown(f.SafeFixHint))
	}
	if note := formatFindingNote(f, vi); note != "" {
		parts = append(parts, "**note:** "+EscapeMarkdown(note))
	}
	return strings.Join(parts, "<br>")
}

func isSafeDocsURL(raw string) bool {
	if !strings.HasPrefix(raw, "https://") || len(raw) <= len("https://") {
		return false
	}
	for _, r := range raw {
		if r < 0x21 || r > 0x7e {
			return false
		}
		if strings.ContainsRune("()<>\"'\\`|[]", r) {
			return false
		}
	}
	return true
}
