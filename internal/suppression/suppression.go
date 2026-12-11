package suppression

import (
	"bufio"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Directive represents a parsed inline `nilgate-ignore` comment.
//
// Supported syntax (in SQL `--`, JS/TS/Go `//`, YAML/Shell `#`):
//
//	-- nilgate-ignore: NG-DB-DRZ-002 reason="executed outside tx by custom runner"
//	-- nilgate-ignore: NG-DB-SQK-001 reason="tiny lookup table" until=2027-01-15
//
// Per Gate M1: `reason` is mandatory; `until` is optional (immutable historical
// SQL migrations do not require expiration dates), but if present it is checked
// against the current UTC date.
type Directive struct {
	RuleID      string
	Reason      string
	Until       *time.Time
	Line        int
	TargetLine  int // directive applies to same line or immediately following non-empty line
	Valid       bool
	InvalidNote string
}

var (
	rePrefix = regexp.MustCompile(`(?:--|//|#)\s*nilgate-ignore\s*:\s*(.+)$`)
	reRuleID = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._\-]{1,63})\b(.*)$`)
	reReason = regexp.MustCompile(`reason\s*=\s*"([^"]+)"`)
	reUntil  = regexp.MustCompile(`\buntil\s*=\s*(\d{4}-\d{2}-\d{2})\b`)
)

// Parse extracts all nilgate-ignore directives from source text.
func Parse(content string, now time.Time) []Directive {
	out := make([]Directive, 0)
	scanner := bufio.NewScanner(strings.NewReader(content))
	lines := make([]string, 0)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}

	today := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)

	for i, line := range lines {
		lineNum := i + 1
		m := rePrefix.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		rest := strings.TrimSpace(m[1])
		rm := reRuleID.FindStringSubmatch(rest)
		if rm == nil {
			out = append(out, Directive{
				Line:        lineNum,
				Valid:       false,
				InvalidNote: "missing rule ID in nilgate-ignore directive",
			})
			continue
		}

		ruleID := rm[1]
		attrs := rm[2]

		d := Directive{
			RuleID: ruleID,
			Line:   lineNum,
		}

		// Determine if comment is inline on code line or standalone above the next line.
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "--") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			// Standalone comment: target next non-blank line.
			d.TargetLine = lineNum + 1
			for j := i + 1; j < len(lines); j++ {
				if strings.TrimSpace(lines[j]) != "" {
					d.TargetLine = j + 1
					break
				}
			}
		} else {
			d.TargetLine = lineNum
		}

		reasonMatch := reReason.FindStringSubmatch(attrs)
		if reasonMatch == nil || strings.TrimSpace(reasonMatch[1]) == "" {
			d.Valid = false
			d.InvalidNote = fmt.Sprintf("nilgate-ignore for %s requires a non-empty reason=\"...\"", ruleID)
			out = append(out, d)
			continue
		}
		d.Reason = strings.TrimSpace(reasonMatch[1])

		if untilMatch := reUntil.FindStringSubmatch(attrs); untilMatch != nil {
			parsedDate, err := time.Parse("2006-01-02", untilMatch[1])
			if err != nil {
				d.Valid = false
				d.InvalidNote = fmt.Sprintf("invalid until date %q (expected YYYY-MM-DD)", untilMatch[1])
				out = append(out, d)
				continue
			}
			d.Until = &parsedDate
			if today.After(parsedDate) {
				d.Valid = false
				d.InvalidNote = fmt.Sprintf("suppression for %s expired on %s", ruleID, untilMatch[1])
				out = append(out, d)
				continue
			}
		}

		d.Valid = true
		out = append(out, d)
	}
	return out
}

// Match returns the active valid Directive suppressing (ruleID, line), if any.
// When line <= 0 (file-level finding), a file-top directive on line 1 matches.
func Match(directives []Directive, ruleID string, line int) (Directive, bool) {
	for _, d := range directives {
		if !d.Valid {
			continue
		}
		if d.RuleID != ruleID && d.RuleID != "*" {
			continue
		}
		if line <= 0 && d.Line == 1 {
			return d, true
		}
		if line > 0 && (d.TargetLine == line || d.Line == line) {
			return d, true
		}
	}
	return Directive{}, false
}
