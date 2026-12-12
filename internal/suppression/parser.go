package suppression

import (
	"regexp"
	"strings"
	"time"
)

var reValidRuleID = regexp.MustCompile(`^NG-[A-Z0-9]+(?:-[A-Z0-9]+)+$`)

type parsedClause struct {
	ruleIDs   []string
	reason    string
	until     *time.Time
	errCode   string
	isExpired bool
}

// extractClausesFromToken trích xuất các mệnh đề sau "nilgate-ignore:" từ token chú thích SQL thật.
func extractClausesFromToken(tok CommentToken) []struct {
	line   int
	clause string
} {
	body := tok.Text
	if tok.Kind == CommentKindLine {
		body = strings.TrimPrefix(body, "--")
	} else {
		body = strings.TrimPrefix(body, "/*")
		body = strings.TrimSuffix(body, "*/")
	}
	segments := strings.Split(body, "\n")
	out := make([]struct {
		line   int
		clause string
	}, 0)
	for idx, seg := range segments {
		lower := strings.ToLower(seg)
		pos := strings.Index(lower, "nilgate-ignore:")
		if pos < 0 {
			continue
		}
		out = append(out, struct {
			line   int
			clause string
		}{
			line:   tok.Line + idx,
			clause: strings.TrimSpace(seg[pos+len("nilgate-ignore:"):]),
		})
	}
	return out
}

// parseDirectiveClause phân tích ngữ pháp đóng: <RULE_ID>[,<RULE_ID>...] reason="<non-empty>" [until=YYYY-MM-DD].
func parseDirectiveClause(clause string, todayUTC time.Time, registeredRules map[string]bool) parsedClause {
	trimmed := strings.TrimSpace(clause)
	if trimmed == "" {
		return parsedClause{errCode: "missing_rule"}
	}
	rulePart, attrPart := splitFirstToken(trimmed)
	ruleIDs, errCode := parseRuleIDList(rulePart, registeredRules)
	if errCode != "" {
		return parsedClause{errCode: errCode}
	}
	reason, until, attrErr := parseClosedAttributes(attrPart, todayUTC)
	if attrErr != "" {
		return parsedClause{
			ruleIDs:   ruleIDs,
			reason:    reason,
			until:     until,
			errCode:   attrErr,
			isExpired: attrErr == "expired_until",
		}
	}
	return parsedClause{ruleIDs: ruleIDs, reason: reason, until: until}
}

func splitFirstToken(s string) (string, string) {
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' || s[i] == '\r' {
			return s[:i], strings.TrimSpace(s[i+1:])
		}
	}
	return s, ""
}

func parseRuleIDList(raw string, registeredRules map[string]bool) ([]string, string) {
	if strings.Contains(raw, "*") {
		return nil, "wildcard_forbidden"
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]bool, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || !reValidRuleID.MatchString(p) {
			return nil, "invalid_rule_id"
		}
		if registeredRules != nil && !registeredRules[p] {
			return nil, "unregistered_rule"
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, ""
}

func parseClosedAttributes(attrs string, todayUTC time.Time) (string, *time.Time, string) {
	var reason string
	var until *time.Time
	var seenReason, seenUntil bool

	for i := 0; i < len(attrs); {
		i = skipSpaces(attrs, i)
		if i >= len(attrs) {
			break
		}
		keyStart := i
		for i < len(attrs) && attrs[i] != '=' && !isSpaceByte(attrs[i]) {
			i++
		}
		if i >= len(attrs) || attrs[i] != '=' {
			return "", nil, "unexpected_token"
		}
		key := attrs[keyStart:i]
		i++ // bỏ qua '='

		switch key {
		case "reason":
			if seenReason {
				return "", nil, "duplicate_attr"
			}
			seenReason = true
			val, next, errCode := parseQuotedReason(attrs, i)
			if errCode != "" {
				return "", nil, errCode
			}
			reason, i = val, next
		case "until":
			if seenUntil {
				return "", nil, "duplicate_attr"
			}
			seenUntil = true
			valEnd := i
			for valEnd < len(attrs) && !isSpaceByte(attrs[valEnd]) {
				valEnd++
			}
			parsed, errCode := parseUntilDate(attrs[i:valEnd], todayUTC)
			if errCode != "" {
				return "", parsed, errCode
			}
			until, i = parsed, valEnd
		default:
			return "", nil, "unknown_attr"
		}
	}
	if !seenReason {
		return "", nil, "missing_reason"
	}
	return reason, until, ""
}

func parseQuotedReason(s string, i int) (string, int, string) {
	if i >= len(s) || s[i] != '"' {
		return "", i, "unclosed_reason"
	}
	i++ // bỏ qua '"' mở
	var b strings.Builder
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
			b.WriteByte(s[i+1])
			i += 2
			continue
		}
		if s[i] == '"' {
			i++ // bỏ qua '"' đóng
			if i < len(s) && !isSpaceByte(s[i]) {
				return "", i, "unexpected_token"
			}
			val := strings.TrimSpace(b.String())
			if val == "" {
				return "", i, "empty_reason"
			}
			return val, i, ""
		}
		b.WriteByte(s[i])
		i++
	}
	return "", i, "unclosed_reason"
}

func parseUntilDate(raw string, todayUTC time.Time) (*time.Time, string) {
	if len(raw) != 10 {
		return nil, "invalid_until"
	}
	parsed, err := time.Parse("2006-01-02", raw)
	if err != nil || parsed.Format("2006-01-02") != raw {
		return nil, "invalid_until"
	}
	if parsed.Before(todayUTC) {
		return &parsed, "expired_until"
	}
	return &parsed, ""
}

func skipSpaces(s string, i int) int {
	for i < len(s) && isSpaceByte(s[i]) {
		i++
	}
	return i
}

func isSpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r'
}
