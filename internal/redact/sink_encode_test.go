package redact

import (
	"errors"
	"strings"
	"testing"
)

func TestEncodeTextStripsANSIOSCControlAndBiDi(t *testing.T) {
	t.Run("cắt sạch CSI, OSC đóng/chưa đóng, DCS, C0/C1 và BiDi nhưng giữ UTF-8 tiếng Việt", func(t *testing.T) {
		cases := []struct {
			name   string
			input  string
			want   string
			forbid []string
		}{
			{"CSI màu", "\x1b[31mCảnh báo\x1b[0m", "Cảnh báo", []string{"\x1b", "[31m"}},
			{"OSC đóng bằng BEL", "pre\x1b]52;c;YWJj\x07post", "prepost", []string{"\x1b", "52;c;", "YWJj"}},
			{"OSC đóng bằng ST", "pre\x1b]0;title\x1b\\post", "prepost", []string{"\x1b", "title"}},
			{"OSC chưa đóng tới cuối dòng", "ok \x1b]52;c;secret_payload\nline2", "ok \nline2", []string{"\x1b", "52;c;", "secret_payload"}},
			{"DCS và ESC lẻ", "a\x1bP1$r\x1b\\b\x1b", "ab", []string{"\x1b", "1$r"}},
			{"C1 8-bit CSI UTF-8 và tiếng Việt", "\u009b31mCảnh báo bảng đắt tiền\u009b0m", "Cảnh báo bảng đắt tiền", []string{"\u009b", "31m"}},
			{"C1 8-bit OSC đóng bằng ST", "pre\u009d52;c;YWJj\u009cpost", "prepost", []string{"\u009d", "52;c;", "YWJj", "\u009c"}},
			{"C1 raw byte 0x9b CSI", "\x9b31mRawOK", "RawOK", []string{"\x9b", "31m"}},
			{"C0 C1 BiDi", "a\x00\x07\x7f\u0085\u0088\u202e\u2066\u200f\u061cb\tc\n", "ab\tc\n", []string{"\x00", "\u202e", "\u2066", "\u0088"}},
		}
		for _, tc := range cases {
			got := EncodeText(tc.input)
			if got != tc.want {
				t.Fatalf("case %s: nhận %q, kỳ vọng %q", tc.name, got, tc.want)
			}
			for _, bad := range tc.forbid {
				if strings.Contains(got, bad) {
					t.Fatalf("case %s còn sót %q trong %q", tc.name, bad, got)
				}
			}
		}
	})
}

func TestEncodeMarkdownAndJSONText(t *testing.T) {
	t.Run("EncodeMarkdown vô hiệu hóa @mention, javascript/vbscript/data, HTML và ký tự bảng", func(t *testing.T) {
		in := "@admin @org/sec [x](javascript:alert(1)) [y](DATA:text/html,1) <script>|`code`\r\nline2"
		got := EncodeMarkdown(in)
		for _, bad := range []string{"@admin", "@org", "javascript:", "data:", "<script>", "|`", "\n", "\r"} {
			if strings.Contains(strings.ToLower(got), bad) {
				t.Fatalf("EncodeMarkdown còn sót %q trong %q", bad, got)
			}
		}
		if !strings.Contains(got, "&#64;admin") || !strings.Contains(got, `\[blocked-uri\]:`) {
			t.Fatalf("EncodeMarkdown chưa thoát @mention hoặc scheme nguy hiểm đúng chuẩn: %q", got)
		}
		if EncodeJSONText("ok\x1b[31m\u202e!") != "ok!" {
			t.Fatalf("EncodeJSONText chưa cắt sạch ANSI/BiDi")
		}
	})

	t.Run("EncodeMarkdown thoát backslash chặn bypass \\[click\\](...) và \\| col2 \\|", func(t *testing.T) {
		gotLink := EncodeMarkdown(`\[click\](https://evil.example)`)
		if gotLink != `\\\[click\\\]\(https://evil.example\)` {
			t.Fatalf("EncodeMarkdown không thoát dấu backslash trước ngoặc vuông: %q", gotLink)
		}
		gotPipe := EncodeMarkdown(`\| col2 \|`)
		if gotPipe != `\\\| col2 \\\|` {
			t.Fatalf("EncodeMarkdown không thoát dấu backslash trước ký tự bảng: %q", gotPipe)
		}
	})
}

func TestRedactValueDeepStructuresAndDepthLimit(t *testing.T) {
	t.Run("RedactValue duyệt đệ quy slice, map, pointer và dừng an toàn khi vượt maxRedactDepth", func(t *testing.T) {
		r := New()
		email := "alice@example.vn"
		type customStr string
		var nilPtr *string
		in := map[string]any{
			"strings": []string{"079099123456", "ok"},
			"strmap":  map[string]string{"bob@corp.vn": "postgresql://u:p@h/db"},
			"ptr":     &email,
			"nilPtr":  nilPtr,
			"custom":  customStr("0912345678"),
			"arr":     [2]string{"a@b.vn", "safe"},
			"typed":   map[customStr]string{"c@d.vn": "0987654321"},
		}
		out := r.RedactValue(in).(map[string]any)
		if strings.Contains(out["strings"].([]string)[0], "079099123456") {
			t.Fatalf("slice string chưa được che: %+v", out["strings"])
		}
		if strings.Contains(out["ptr"].(string), "alice@example.vn") || out["nilPtr"] != nil {
			t.Fatalf("pointer chưa được xử lý đúng: ptr=%v nilPtr=%v", out["ptr"], out["nilPtr"])
		}
		if strings.Contains(out["custom"].(string), "0912345678") {
			t.Fatalf("custom string chưa được che: %v", out["custom"])
		}
		if strings.Contains(out["arr"].([]any)[0].(string), "a@b.vn") {
			t.Fatalf("array chưa được che: %+v", out["arr"])
		}
		for k, v := range out["typed"].(map[string]any) {
			if strings.Contains(k, "c@d.vn") || strings.Contains(v.(string), "0987654321") {
				t.Fatalf("typed map chưa che key/value: k=%q v=%v", k, v)
			}
		}

		deep := map[string]any{}
		cur := deep
		for i := 0; i < maxRedactDepth+5; i++ {
			next := map[string]any{}
			cur["n"] = next
			cur = next
		}
		_ = r.RedactValue(deep)
		if r.Summary().DroppedFieldCount == 0 {
			t.Fatalf("cấu trúc vượt maxRedactDepth phải tăng DroppedFieldCount")
		}
	})
}

func TestSanitizeParseErrorStripsPGDetailAndLiterals(t *testing.T) {
	t.Run("TC-007: SanitizeParseError cắt sạch DETAIL, CONTEXT và mọi hằng nhạy cảm", func(t *testing.T) {
		raw := errors.New("ERROR: syntax error at or near \"079099123456\"\nDETAIL: Key (email)=(user@corp.vn) dsn=postgresql://u:p@h/db phone=0\u0301912345678\nCONTEXT: PL/pgSQL")
		got := SanitizeParseError("libpg_query", raw, 12, 7, "42601")
		for _, bad := range []string{"079099123456", "user@corp.vn", "postgresql://", "u:p", "912345678", "DETAIL:", "CONTEXT:"} {
			if strings.Contains(got, bad) {
				t.Fatalf("SanitizeParseError rò rỉ %q trong %q", bad, got)
			}
		}
		if !strings.Contains(got, "syntax_error") || !strings.Contains(got, "[42601]") || !strings.Contains(got, "line 12, column 7") {
			t.Fatalf("thiếu siêu dữ liệu cấu trúc trong SanitizeParseError: %q", got)
		}
	})
}
