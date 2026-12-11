package redact

import (
	"errors"
	"strings"
	"testing"
	"time"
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

func TestTC007UnicodeNFKCEmailJWTAndNestedFilterMap(t *testing.T) {
	t.Run("PolicyVersion khớp d8.v2 và che sạch email, CCCD NFKC/zero-width, SĐT NFD, JWT trần, DSN đầy đủ", func(t *testing.T) {
		if PolicyVersion != "d8.v2" {
			t.Fatalf("kỳ vọng PolicyVersion=d8.v2, nhận %q", PolicyVersion)
		}
		r := New()
		cases := []struct {
			name   string
			input  string
			forbid []string
		}{
			{"email", "contact user.name+tag@corp.vn now", []string{"user.name+tag@corp.vn", "corp.vn"}},
			{"cccd fullwidth NFKC", "CCCD ０７９０９９１２３４５６", []string{"079099123456", "０７９０"}},
			{"cccd zero-width", "ID 079\u200b099\u200c123\u200d456", []string{"079", "123"}},
			{"phone NFD combining", "SĐT 0\u0301912\u200b345\u200c678", []string{"912", "345", "678"}},
			{"jwt trần", "tok=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sigSecret987654", []string{"sigSecret987654", "eyJhbGciOiJIUzI1NiJ9"}},
			{"dsn đầy đủ", "err postgresql://u:p@db.internal:5432/prod", []string{"u:p", "db.internal", "/prod"}},
			{"dsn chứa ngoặc trong mật khẩu", "err postgresql://u:p(1)@db.internal:5432/prod", []string{"u:p", "db.internal", "/prod"}},
		}
		for _, tc := range cases {
			got := r.Text(tc.input)
			for _, f := range tc.forbid {
				if strings.Contains(got, f) {
					t.Fatalf("rò rỉ %s: đầu ra %q vẫn chứa %q", tc.name, got, f)
				}
			}
		}
	})

	t.Run("FilterMap đệ quy 3 tầng che cả key và value trong map và slice lồng nhau", func(t *testing.T) {
		r := New()
		nested := map[string]any{
			"meta": map[string]any{
				"user@corp.vn": []any{
					map[string]any{
						"dsn":  "postgresql://u:p@host.local/app",
						"cccd": "079099123456",
					},
				},
			},
		}
		out := r.FilterMap(nested, map[string]bool{"meta": true})
		metaMap := out["meta"].(map[string]any)
		for k, v := range metaMap {
			if strings.Contains(k, "user@corp.vn") {
				t.Fatalf("key lồng nhau chứa email chưa bị che: %q", k)
			}
			inner := v.([]any)[0].(map[string]any)
			if strings.Contains(inner["dsn"].(string), "host.local") || strings.Contains(inner["cccd"].(string), "079099123456") {
				t.Fatalf("value lồng nhau 3 tầng chưa bị che: %+v", inner)
			}
		}
	})
}

func TestRedactValueStructsAndTimePreservation(t *testing.T) {
	t.Run("RedactValue đệ quy qua struct, slice struct, map lồng struct và giữ nguyên time.Time", func(t *testing.T) {
		type item struct {
			Note string
		}
		type envelope struct {
			Owner   string
			Created time.Time
			Items   []item
			Meta    map[string]any
		}
		now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
		r := New()
		got := r.RedactValue(envelope{
			Owner:   "admin@corp.vn",
			Created: now,
			Items:   []item{{Note: "CCCD 079099123456"}},
			Meta:    map[string]any{"inner": item{Note: "postgresql://u:p(1)@db.internal/app"}},
		}).(envelope)

		if strings.Contains(got.Owner, "admin@corp.vn") || !got.Created.Equal(now) {
			t.Fatalf("struct không được che đúng hoặc hỏng time.Time: %+v", got)
		}
		if strings.Contains(got.Items[0].Note, "079099123456") {
			t.Fatalf("slice struct con chưa được che: %+v", got.Items)
		}
		if strings.Contains(got.Meta["inner"].(item).Note, "db.internal") {
			t.Fatalf("struct lồng trong map chưa được che: %+v", got.Meta)
		}
	})
}
