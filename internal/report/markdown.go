package report

import (
	"fmt"
	"strings"
)

// RenderMarkdown kết xuất bình luận PR đã thoát ký tự an toàn (EN mặc định, hỗ trợ --lang vi)
// kèm đánh dấu định danh monorepo (<!-- nilgate-report:id=<hash> -->).
func RenderMarkdown(rep *EvidenceReport, lang, targetKey string) string {
	vi := strings.EqualFold(lang, "vi")
	var b strings.Builder

	fmt.Fprintf(&b, "<!-- nilgate-report:id=%s -->\n", TargetMarkerHash(targetKey))
	writeMarkdownHeader(&b, rep, vi)

	b.WriteString("\n")
	if len(rep.Findings) == 0 {
		if vi {
			b.WriteString("Không ghi nhận phát hiện nào.\n")
		} else {
			b.WriteString("No findings reported.\n")
		}
		writeMarkdownDetails(&b, rep, vi)
		return b.String()
	}

	if vi {
		b.WriteString("| Quy tắc | Chế độ | Vị trí | Chi tiết | Gợi ý sửa an toàn |\n")
	} else {
		b.WriteString("| Rule | Mode | Location | Details | Safe Fix Hint |\n")
	}
	b.WriteString("|---|---|---|---|---|\n")
	for _, f := range rep.Findings {
		writeMarkdownFindingRow(&b, f)
	}
	writeMarkdownDetails(&b, rep, vi)
	return b.String()
}

func writeMarkdownHeader(b *strings.Builder, rep *EvidenceReport, vi bool) {
	if vi {
		fmt.Fprintf(b, "## nilgate — Báo cáo kiểm chứng (`%s`)\n\n", rep.Status)
		fmt.Fprintf(b, "- **Mã thoát:** `%d` · **Policy digest:** `%s` (`%s`)\n", rep.ExitCode, EscapeMarkdown(rep.PolicyDigest), EscapeMarkdown(rep.PolicySource))
	} else {
		fmt.Fprintf(b, "## nilgate — Verification Report (`%s`)\n\n", rep.Status)
		fmt.Fprintf(b, "- **Exit code:** `%d` · **Policy digest:** `%s` (`%s`)\n", rep.ExitCode, EscapeMarkdown(rep.PolicyDigest), EscapeMarkdown(rep.PolicySource))
	}
	if rep.IncompleteReason == "" {
		return
	}
	if vi {
		fmt.Fprintf(b, "- **Lý do chưa hoàn tất (`INCOMPLETE`):** %s\n", EscapeMarkdown(rep.IncompleteReason))
	} else {
		fmt.Fprintf(b, "- **Incomplete reason:** %s\n", EscapeMarkdown(rep.IncompleteReason))
	}
}

func writeMarkdownFindingRow(b *strings.Builder, f Finding) {
	loc := formatMarkdownLocation(f.Location)
	modeLabel := EscapeMarkdown(f.Mode)
	if f.Suppressed {
		modeLabel = fmt.Sprintf("suppressed (%s)", EscapeMarkdown(f.SuppressionReason))
	}
	hint := EscapeMarkdown(f.SafeFixHint)
	if hint == "" {
		hint = "—"
	}
	fmt.Fprintf(b, "| `%s` | %s | `%s` | %s | %s |\n",
		escapeMarkdownCodeSpan(f.RuleID),
		modeLabel,
		loc,
		EscapeMarkdown(f.Message),
		hint,
	)
}

// RenderText kết xuất tóm tắt đầu ra dòng lệnh an toàn ANSI theo ngôn ngữ en|vi.
func RenderText(rep *EvidenceReport, lang string) string {
	vi := strings.EqualFold(lang, "vi")
	var b strings.Builder

	if vi {
		fmt.Fprintf(&b, "nilgate [%s] mã thoát=%d chính sách=%s (%s)\n",
			rep.Status, rep.ExitCode, StripANSI(rep.PolicyDigest), StripANSI(rep.PolicySource))
	} else {
		fmt.Fprintf(&b, "nilgate [%s] exit=%d policy=%s (%s)\n",
			rep.Status, rep.ExitCode, StripANSI(rep.PolicyDigest), StripANSI(rep.PolicySource))
	}

	if rep.IncompleteReason != "" {
		if vi {
			fmt.Fprintf(&b, "  chưa hoàn tất: %s\n", StripANSI(rep.IncompleteReason))
		} else {
			fmt.Fprintf(&b, "  incomplete: %s\n", StripANSI(rep.IncompleteReason))
		}
	}
	for _, f := range rep.Findings {
		tag := strings.ToUpper(f.Mode)
		if f.Suppressed {
			tag = "SUPPRESSED"
		}
		loc := StripANSI(f.Location.File)
		if f.Location.StartLine > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Location.StartLine)
		}
		fmt.Fprintf(&b, "  [%s] %s (%s): %s\n", tag, StripANSI(f.RuleID), loc, StripANSI(f.Message))
		if f.SafeFixHint != "" {
			if vi {
				fmt.Fprintf(&b, "    gợi ý sửa: %s\n", StripANSI(f.SafeFixHint))
			} else {
				fmt.Fprintf(&b, "    fix: %s\n", StripANSI(f.SafeFixHint))
			}
		}
	}
	writeTextDetails(&b, rep, vi)
	return b.String()
}
