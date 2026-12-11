package redact

import (
	"errors"
	"strings"
	"testing"
)

func TestRedactorSecretsAndVietnamPIINFD(t *testing.T) {
	r := New()

	cases := []struct {
		name   string
		input  string
		forbid string
	}{
		{"postgres URI", "connect postgres://appuser:MyDbPass#2026@db.prod:5432/core", "MyDbPass#2026"},
		{"github pat", "Authorization: ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345", "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345"},
		{"aws key", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		{"api key", "openai key sk-live-secret-abcdef123456", "sk-live-secret-abcdef123456"},
		{"vn cccd nfd", "Ca\u0306n cu\u031bo\u031b\u0301c 079095012345", "079095012345"},
		{"vn phone +84", "Lien he +84 912.345.678 ngay", "912.345.678"},
		{"vn phone 09", "SDT 0987654321", "0987654321"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := r.Text(tc.input)
			if strings.Contains(got, tc.forbid) {
				t.Fatalf("D8 leak in %s: output=%q still contains %q", tc.name, got, tc.forbid)
			}
		})
	}

	sum := r.Summary()
	if !sum.CanaryPassed {
		t.Fatalf("expected CanaryPassed=true")
	}
	if len(sum.RuleHits) == 0 {
		t.Fatalf("expected non-empty RuleHits")
	}
}

func TestFilterMapFailClosed(t *testing.T) {
	r := New()
	out := r.FilterMap(map[string]any{
		"ruleId": "NG-DB-DRZ-002",
		"rawSql": "INSERT INTO t VALUES ('sk-live-1234567890abcd')",
		"note":   "Contact 0987654321",
	}, map[string]bool{
		"ruleId": true,
		"note":   true,
	})

	if _, leaked := out["rawSql"]; leaked {
		t.Fatalf("disallowed field rawSql was not dropped")
	}
	if strings.Contains(out["note"].(string), "0987654321") {
		t.Fatalf("allowed field note was not redacted: %v", out["note"])
	}
	if r.Summary().DroppedFieldCount != 1 {
		t.Fatalf("expected DroppedFieldCount=1, got %d", r.Summary().DroppedFieldCount)
	}
}

func TestScrubParserErrorZeroLeak(t *testing.T) {
	raw := errors.New(`syntax error at or near "sk-live-secret-999999999"`)
	safe := ScrubParserError("libpg_query", raw)
	if strings.Contains(safe, "sk-live-secret-999999999") {
		t.Fatalf("ScrubParserError leaked raw SQL token: %q", safe)
	}
	if !strings.Contains(safe, "syntax_error") {
		t.Fatalf("expected syntax_error category, got %q", safe)
	}
}
