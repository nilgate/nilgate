package report

import (
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	ansiReset      = "\x1b[0m"
	ansiBoldRed    = "\x1b[1;31m"
	ansiBoldGreen  = "\x1b[1;32m"
	ansiBoldYellow = "\x1b[1;33m"
	ansiCyan       = "\x1b[36m"
	ansiDim        = "\x1b[2m"
)

// TextOptions điều khiển tùy chọn hiển thị cho kênh đầu ra văn bản dòng lệnh.
type TextOptions struct {
	Color bool
}

// ShouldUseColor kiểm tra điều kiện bật màu ANSI theo chuẩn no-color.org và non-TTY:
// tắt ngay khi NO_COLOR khác rỗng, TERM rỗng/dumb, hoặc đích ghi không phải char-device TTY.
func ShouldUseColor(w io.Writer, getenv func(string) string) bool {
	if getenv == nil {
		getenv = os.Getenv
	}
	if getenv("NO_COLOR") != "" {
		return false
	}
	term := strings.TrimSpace(getenv("TERM"))
	if term == "" || strings.EqualFold(term, "dumb") {
		return false
	}
	file, ok := w.(*os.File)
	if !ok || file == nil {
		return false
	}
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// RenderText kết xuất tóm tắt đầu ra dòng lệnh chuẩn rustc không ANSI (an toàn cho tệp và non-TTY).
func RenderText(rep *EvidenceReport, lang string) string {
	return RenderTextWithOptions(rep, lang, TextOptions{Color: false})
}

// RenderTextWithOptions kết xuất đầu ra dòng lệnh chuẩn rustc kèm tùy chọn tô màu ANSI tĩnh an toàn.
func RenderTextWithOptions(rep *EvidenceReport, lang string, opts TextOptions) string {
	if rep == nil {
		return ""
	}
	vi := strings.EqualFold(lang, "vi")
	var b strings.Builder

	writeTextHeader(&b, rep, vi, opts.Color)
	for _, f := range rep.Findings {
		b.WriteString("\n")
		writeTextFinding(&b, f, vi, opts.Color)
	}
	writeTextDetails(&b, rep, opts.Color)
	return b.String()
}

func writeTextHeader(b *strings.Builder, rep *EvidenceReport, vi, color bool) {
	badge := paintANSI(color, statusANSICode(rep.Status), fmt.Sprintf("[%s]", sanitizeTextLine(string(rep.Status))))
	groups := formatGroupsLabel(rep.Groups)
	counts := formatSummaryCounts(countReport(rep), vi)
	if vi {
		fmt.Fprintf(b, "%s nilgate %s · mã thoát=%d · %s\n", badge, groups, rep.ExitCode, counts)
		fmt.Fprintf(b, "chính sách: %s (%s)\n", sanitizeTextLine(rep.PolicySource), shortPolicyDigest(rep.PolicyDigest))
	} else {
		fmt.Fprintf(b, "%s nilgate %s · exit=%d · %s\n", badge, groups, rep.ExitCode, counts)
		fmt.Fprintf(b, "policy: %s (%s)\n", sanitizeTextLine(rep.PolicySource), shortPolicyDigest(rep.PolicyDigest))
	}
	if rep.IncompleteReason != "" {
		if vi {
			fmt.Fprintf(b, "chưa hoàn tất: %s\n", sanitizeTextLine(rep.IncompleteReason))
		} else {
			fmt.Fprintf(b, "incomplete: %s\n", sanitizeTextLine(rep.IncompleteReason))
		}
	}
}

func writeTextFinding(b *strings.Builder, f Finding, vi, color bool) {
	sevLabel, sevCode := findingSeverityBadge(f)
	modeTag := findingModeBadge(f)
	loc := formatTextLocation(f.Location)
	if loc != "" {
		fmt.Fprintf(b, "%s [%s] %s  %s\n", paintANSI(color, sevCode, sevLabel), modeTag, sanitizeTextLine(f.RuleID), loc)
	} else {
		fmt.Fprintf(b, "%s [%s] %s\n", paintANSI(color, sevCode, sevLabel), modeTag, sanitizeTextLine(f.RuleID))
	}
	if target := sanitizeTextLine(formatTargetObject(f.TargetObject)); target != "" {
		fmt.Fprintf(b, "  %s %s\n", paintANSI(color, ansiDim, "target:"), target)
	}
	fmt.Fprintf(b, "  %s    %s\n", paintANSI(color, ansiDim, "why:"), sanitizeTextLine(f.Message))
	if f.ImpactEstimate != "" {
		fmt.Fprintf(b, "  %s %s\n", paintANSI(color, ansiDim, "impact:"), sanitizeTextLine(f.ImpactEstimate))
	}
	if f.SafeFixHint != "" {
		fmt.Fprintf(b, "  %s    %s\n", paintANSI(color, ansiCyan, "fix:"), sanitizeTextLine(f.SafeFixHint))
	}
	if note := formatFindingNote(f, vi); note != "" {
		fmt.Fprintf(b, "  %s   %s\n", paintANSI(color, ansiDim, "note:"), sanitizeTextLine(note))
	}
	if f.DocsURL != "" {
		fmt.Fprintf(b, "  %s   %s\n", paintANSI(color, ansiCyan, "docs:"), sanitizeTextLine(f.DocsURL))
	}
}

func writeTextDetails(b *strings.Builder, rep *EvidenceReport, color bool) {
	for _, g := range rep.CoverageGaps {
		b.WriteString("\n")
		cat := strings.ToUpper(sanitizeTextLine(g.Category))
		loc := formatTextLocation(g.Location)
		if loc != "" {
			fmt.Fprintf(b, "%s [%s] %s  %s\n", paintANSI(color, ansiBoldYellow, "GAP  "), cat, sanitizeTextLine(g.RuleID), loc)
		} else {
			fmt.Fprintf(b, "%s [%s] %s\n", paintANSI(color, ansiBoldYellow, "GAP  "), cat, sanitizeTextLine(g.RuleID))
		}
		detail := sanitizeTextLine(g.Detail)
		if construct := sanitizeTextLine(g.Construct); construct != "" {
			detail = construct + ": " + detail
		}
		fmt.Fprintf(b, "  %s   %s\n", paintANSI(color, ansiDim, "note:"), detail)
	}
	for _, s := range rep.NewSuppressions {
		b.WriteString("\n")
		state := strings.ToUpper(sanitizeTextLine(s.State))
		loc := formatTextLocation(s.Location)
		if loc != "" {
			fmt.Fprintf(b, "%s [%s] %s  %s\n", paintANSI(color, ansiBoldYellow, "SUPP "), state, sanitizeTextLine(s.RuleID), loc)
		} else {
			fmt.Fprintf(b, "%s [%s] %s\n", paintANSI(color, ansiBoldYellow, "SUPP "), state, sanitizeTextLine(s.RuleID))
		}
		note := sanitizeTextLine(s.Reason)
		if approver := sanitizeTextLine(s.ApprovedBy); approver != "" {
			note = fmt.Sprintf("%s (approvedBy=%s)", note, approver)
		}
		fmt.Fprintf(b, "  %s   %s\n", paintANSI(color, ansiDim, "note:"), note)
	}
}

func statusANSICode(status Status) string {
	switch status {
	case StatusPass:
		return ansiBoldGreen
	case StatusFail:
		return ansiBoldRed
	default:
		return ansiBoldYellow
	}
}

func findingSeverityBadge(f Finding) (string, string) {
	switch f.Severity {
	case SeverityError:
		return "ERROR", ansiBoldRed
	case SeverityWarning:
		return "WARN ", ansiBoldYellow
	case SeverityInfo:
		return "INFO ", ansiCyan
	default:
		if strings.EqualFold(f.Mode, "blocking") {
			return "ERROR", ansiBoldRed
		}
		return "WARN ", ansiBoldYellow
	}
}

func findingModeBadge(f Finding) string {
	if f.Suppressed {
		return "SUPPRESSED"
	}
	if mode := sanitizeTextLine(f.Mode); mode != "" {
		return strings.ToUpper(mode)
	}
	return "ADVISORY"
}

func paintANSI(enabled bool, code, label string) string {
	if !enabled {
		return label
	}
	return code + label + ansiReset
}
