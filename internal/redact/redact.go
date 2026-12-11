package redact

import (
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// PolicyVersion identifies the active redaction ruleset (Architecture D8).
const PolicyVersion = "v0.1"

// Summary matches EvidenceReport.v0 redaction telemetry (D8).
type Summary struct {
	PolicyVersion     string         `json:"policyVersion"`
	DroppedFieldCount int            `json:"droppedFieldCount"`
	RuleHits          map[string]int `json:"ruleHits"`
	CanaryPassed      bool           `json:"canaryPassed"`
}

type rule struct {
	id          string
	pattern     *regexp.Regexp
	replacement string
}

// Redactor is the single source of truth for evidence/log/diagnostic redaction (D8).
type Redactor struct {
	rules             []rule
	ruleHits          map[string]int
	droppedFieldCount int
}

// New constructs a Redactor with default D8 patterns (secrets, DB URIs, VN CCCD/phone).
func New() *Redactor {
	return &Redactor{
		ruleHits: make(map[string]int),
		rules: []rule{
			{
				id:          "pem_private_key",
				pattern:     regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
				replacement: "[REDACTED:PRIVATE_KEY]",
			},
			{
				id:          "db_uri_password",
				pattern:     regexp.MustCompile(`(?i)\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://([^:/\s@]+):([^@\s]+)@`),
				replacement: "$1://$2:[REDACTED:DB_PASSWORD]@",
			},
			{
				id:          "github_token",
				pattern:     regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
				replacement: "[REDACTED:GITHUB_TOKEN]",
			},
			{
				id:          "aws_access_key",
				pattern:     regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
				replacement: "[REDACTED:AWS_KEY]",
			},
			{
				id:          "api_secret_key",
				pattern:     regexp.MustCompile(`\b(sk-(?:live|test|proj|ant-)?[A-Za-z0-9_\-]{12,}|pk_live_[A-Za-z0-9]{12,})\b`),
				replacement: "[REDACTED:API_KEY]",
			},
			{
				id:          "jwt_bearer",
				pattern:     regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+`),
				replacement: "Bearer [REDACTED:JWT]",
			},
			{
				id:          "kv_secret",
				pattern:     regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\s*([=:])\s*(['"]?)([^\s'",;]{4,})(['"]?)`),
				replacement: "$1$2$3[REDACTED:SECRET]$5",
			},
			{
				id:          "vn_cccd",
				pattern:     regexp.MustCompile(`(?i)\b((?:cccd|cmnd|căn cước|can cuoc|id_number|citizen_id)[^\d]{0,12})?(0[0-9]{11})\b`),
				replacement: "${1}[REDACTED:VN_CCCD]",
			},
			{
				id:          "vn_phone",
				pattern:     regexp.MustCompile(`(?:\+84[.\-\s]?|\b84[.\-\s]?|\b0)(?:3|5|7|8|9)(?:[.\-\s]?[0-9]){8}\b`),
				replacement: "[REDACTED:VN_PHONE]",
			},
		},
	}
}

// Text normalizes Unicode to NFC (handling VN NFC/NFD accents per D8) and scrubs
// all matched secret & PII patterns, recording rule hit counts.
func (r *Redactor) Text(input string) string {
	if input == "" {
		return ""
	}
	out := norm.NFC.String(input)
	for _, rl := range r.rules {
		matches := rl.pattern.FindAllStringIndex(out, -1)
		if len(matches) > 0 {
			r.ruleHits[rl.id] += len(matches)
			out = rl.pattern.ReplaceAllString(out, rl.replacement)
		}
	}
	return out
}

// FilterMap applies a fail-closed field allowlist to an arbitrary evidence map
// (D8). Disallowed keys are dropped and counted; allowed string values are redacted.
func (r *Redactor) FilterMap(in map[string]any, allowlist map[string]bool) map[string]any {
	out := make(map[string]any)
	for k, v := range in {
		if !allowlist[k] {
			r.droppedFieldCount++
			continue
		}
		switch val := v.(type) {
		case string:
			out[k] = r.Text(val)
		default:
			out[k] = val
		}
	}
	return out
}

// ScrubParserError converts any raw SQL/DSL parser error into a safe diagnostic
// category that NEVER echoes raw SQL tokens or literals (D8 & ADR-001 finding S1).
func ScrubParserError(engine string, rawErr error) string {
	if rawErr == nil {
		return ""
	}
	msg := strings.ToLower(rawErr.Error())
	category := "parse_failure"
	switch {
	case strings.Contains(msg, "unterminated quoted string"):
		category = "unterminated_string"
	case strings.Contains(msg, "at end of input"):
		category = "unexpected_eof"
	case strings.Contains(msg, "syntax error"):
		category = "syntax_error"
	}
	return fmt.Sprintf("%s %s (raw SQL token redacted per D8)", engine, category)
}

// VerifyCanary executes a synthetic canary check against a fresh Redactor
// instance (without polluting real run counters) to verify secrets & VN PII
// cannot pass through unredacted (Architecture D8).
func VerifyCanary() bool {
	probe := New()
	canaries := []struct {
		input  string
		needle string
	}{
		{"token=sk-live-canary-1234567890abcdef", "sk-live-canary-1234567890abcdef"},
		{"postgres://admin:SuperSecretPass99@db.internal:5432/app", "SuperSecretPass99"},
		{"ghp_CanaryToken1234567890abcdef12345", "ghp_CanaryToken1234567890abcdef12345"},
		{"Ca\u0306n cu\u031bo\u031b\u0301c 079095012345", "079095012345"}, // NFD Vietnamese + CCCD
		{"SDT +84 912-345-678", "912-345-678"},
	}
	for _, c := range canaries {
		scrubbed := probe.Text(c.input)
		if strings.Contains(scrubbed, c.needle) {
			return false
		}
	}
	return true
}

// Summary returns the final redaction summary including a live canary check.
func (r *Redactor) Summary() Summary {
	hits := make(map[string]int, len(r.ruleHits))
	for k, v := range r.ruleHits {
		hits[k] = v
	}
	return Summary{
		PolicyVersion:     PolicyVersion,
		DroppedFieldCount: r.droppedFieldCount,
		RuleHits:          hits,
		CanaryPassed:      VerifyCanary(),
	}
}
