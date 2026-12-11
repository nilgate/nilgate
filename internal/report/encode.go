package report

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// ANSI CSI / OSC / control sequence pattern (prevents terminal injection via malicious SQL identifiers/reasons).
var reANSI = regexp.MustCompile(`\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)

// StripANSI removes ANSI escape sequences and dangerous ASCII control characters
// while keeping printable UTF-8, spaces, and tabs.
func StripANSI(s string) string {
	cleaned := reANSI.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r == '\r':
			continue
		case r < 0x20 || r == 0x7f:
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// EscapeMarkdown escapes untrusted strings (SQL table/column identifiers, file paths,
// inline suppression reasons) before rendering inside Markdown tables or PR comments
// posted by github-actions[bot] (Gate M1 Output Encoder — §8 #14).
func EscapeMarkdown(s string) string {
	s = StripANSI(s)
	// Prevent HTML tag/comment injection and Markdown table/link/code-fence breakout.
	replacer := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"`", "\\`",
		"[", "\\[",
		"]", "\\]",
		"|", "\\|",
		"\n", " ",
	)
	return replacer.Replace(s)
}

// TargetMarkerHash produces a short stable hex ID for monorepo PR comment markers:
// <!-- nilgate-report:id=<hash> -->
func TargetMarkerHash(target string) string {
	if strings.TrimSpace(target) == "" {
		target = "default"
	}
	sum := sha256.Sum256([]byte(target))
	return hex.EncodeToString(sum[:8])
}
