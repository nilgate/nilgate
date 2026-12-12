package redact

import (
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// PolicyVersion định danh phiên bản bộ quy tắc che lọc nhạy cảm (SPEC-003 / D8).
const PolicyVersion = "d8.v2"

// Summary biểu diễn tổng kết che lọc đầu ra trong EvidenceReport.v0 (D8).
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

// Redactor là nguồn chân lý duy nhất cho việc che lọc dữ liệu nhạy cảm trên báo cáo và nhật ký (D8).
type Redactor struct {
	rules             []rule
	ruleHits          map[string]int
	droppedFieldCount int
}

// New khởi tạo Redactor với đầy đủ luật D8 (khóa bí mật, DSN, JWT trần, email, CCCD, SĐT Việt Nam).
func New() *Redactor {
	return &Redactor{
		ruleHits: make(map[string]int),
		rules:    defaultRules(),
	}
}

func defaultRules() []rule {
	return []rule{
		{
			id:          "pem_private_key",
			pattern:     regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
			replacement: "[REDACTED:PRIVATE_KEY]",
		},
		{
			id:          "db_uri",
			pattern:     regexp.MustCompile("(?i)\\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|redis|rediss|amqp|amqps)://[^\\s'\"<>`\\]]+"),
			replacement: "[REDACTED:DB_URI]",
		},
		{
			id:          "github_token",
			pattern:     regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
			replacement: "[REDACTED:GITHUB_TOKEN]",
		},
		{
			id:          "aws_access_key",
			pattern:     regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
			replacement: "[REDACTED:AWS_KEY]",
		},
		{
			id:          "api_secret_key",
			pattern:     regexp.MustCompile(`\b(?:sk-(?:live|test|proj|ant-)?[A-Za-z0-9_\-]{12,}|pk_live_[A-Za-z0-9]{12,})\b`),
			replacement: "[REDACTED:API_KEY]",
		},
		{
			id:          "jwt_bearer",
			pattern:     regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+`),
			replacement: "Bearer [REDACTED:JWT]",
		},
		{
			id:          "jwt_raw",
			pattern:     regexp.MustCompile(`\beyJ[A-Za-z0-9\-_]{4,}\.eyJ[A-Za-z0-9\-_]{4,}\.[A-Za-z0-9\-_]{4,}\b`),
			replacement: "[REDACTED:JWT]",
		},
		{
			id:          "email",
			pattern:     regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b`),
			replacement: "[REDACTED:EMAIL]",
		},
		{
			id:          "kv_secret",
			pattern:     regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\s*([=:])\s*(['"]?)([^\s'",;]{4,})(['"]?)`),
			replacement: "$1$2$3[REDACTED:SECRET]$5",
		},
		{
			id:          "vn_cccd",
			pattern:     regexp.MustCompile(`(?i)\b((?:cccd|cmnd|căn cước|can cuoc|id_number|citizen_id)[^\d]{0,12})?(0[0-9]{2}[.\-\s]?[0-9]{3}[.\-\s]?[0-9]{3}[.\-\s]?[0-9]{3})\b`),
			replacement: "${1}[REDACTED:VN_CCCD]",
		},
		{
			id:          "vn_phone",
			pattern:     regexp.MustCompile(`(?:\+84[.\-\s]?|\b0084[.\-\s]?|\b84[.\-\s]?|\b0)(?:3|5|7|8|9)(?:[.\-\s]?[0-9]){8}\b`),
			replacement: "[REDACTED:VN_PHONE]",
		},
	}
}

// Text chuẩn hóa Unicode NFKC, loại bỏ ký tự zero-width/dấu tổ hợp gắn trên chữ số và che lọc mọi mẫu nhạy cảm.
func (r *Redactor) Text(input string) string {
	if input == "" {
		return ""
	}
	out := normalizeForScan(input)
	for _, rl := range r.rules {
		matches := rl.pattern.FindAllStringIndex(out, -1)
		if len(matches) > 0 {
			r.ruleHits[rl.id] += len(matches)
			out = rl.pattern.ReplaceAllString(out, rl.replacement)
		}
	}
	return out
}

// normalizeForScan chuẩn hóa NFKC, cắt ký tự zero-width/soft-hyphen và dấu tổ hợp gắn bất thường trên chữ số.
func normalizeForScan(input string) string {
	normalized := norm.NFKC.String(input)
	var b strings.Builder
	b.Grow(len(normalized))
	var prev rune
	for _, r := range normalized {
		if isZeroWidthRune(r) {
			continue
		}
		if unicode.Is(unicode.Mn, r) && (prev >= '0' && prev <= '9' || prev == '+' || prev == '@') {
			continue
		}
		b.WriteRune(r)
		prev = r
	}
	return b.String()
}

func isZeroWidthRune(r rune) bool {
	switch r {
	case '\u200b', '\u200c', '\u200d', '\ufeff', '\u00ad', '\u2060':
		return true
	default:
		return false
	}
}

// FilterMap áp dụng danh sách trường cho phép (fail-closed) và che lọc đệ quy toàn bộ map/slice lồng nhau.
func (r *Redactor) FilterMap(in map[string]any, allowlist map[string]bool) map[string]any {
	out := make(map[string]any)
	for k, v := range in {
		if !allowlist[k] {
			r.droppedFieldCount++
			continue
		}
		out[r.Text(k)] = r.RedactValue(v)
	}
	return out
}

// VerifyCanary chạy phép thử tự kiểm với gói mẫu bẫy tổng hợp (PII, NFKC/NFD, email, DSN, JWT, sink encoders).
func VerifyCanary() bool {
	probe := New()
	canaries := []struct {
		input  string
		needle string
	}{
		{"token=sk-live-canary-1234567890abcdef", "sk-live-canary-1234567890abcdef"},
		{"postgresql://canary_user:SuperSecretPass99@db.internal:5432/app", "SuperSecretPass99"},
		{"postgresql://canary_user:SuperSecretPass99@db.internal:5432/app", "db.internal"},
		{"ghp_CanaryToken1234567890abcdef12345", "ghp_CanaryToken1234567890abcdef12345"},
		{"contact canary.user+tag@corp.vn", "canary.user+tag@corp.vn"},
		{"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.sigCanary12345", "sigCanary12345"},
		{"Ca\u0306n cu\u031bo\u031b\u0301c 079095012345", "079095012345"},
		{"CCCD ０７９０９９１２３４５６", "079099123456"},
		{"SĐT 0\u0301912\u200b345\u200c678", "912"},
	}
	for _, c := range canaries {
		if strings.Contains(probe.Text(c.input), c.needle) {
			return false
		}
	}
	txt := EncodeText("\x1b]52;c;YWJj\u202eok")
	if strings.Contains(txt, "\x1b") || strings.Contains(txt, "52;c;") || strings.Contains(txt, "\u202e") {
		return false
	}
	md := EncodeMarkdown("@admin [x](javascript:alert(1))")
	return !strings.Contains(md, "@admin") && !strings.Contains(strings.ToLower(md), "javascript:")
}

// Summary trả về tổng kết che lọc cuối phiên kèm trạng thái tự kiểm canary.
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
