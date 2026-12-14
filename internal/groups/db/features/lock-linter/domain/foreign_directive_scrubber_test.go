package domain

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestScrubForeignDirectives_TC004AndByteLengthPreservation(t *testing.T) {
	t.Run("TC-004 & BR-005: tẩy sạch squawk-ignore/pgfence-ignore mọi biến thể, giữ nguyên nilgate-ignore và độ dài byte/CRLF", func(t *testing.T) {
		orig := strings.Join([]string{
			"-- nilgate-ignore: NG-DB-SQK-R01 reason=\"valid approved\"",
			"-- squawk-ignore prefer-robust-stmts",
			"-- SQUAWK-IGNORE-FILE",
			"/*\r\n * squawk-ignore ban-drop-column\r\n * pgfence-ignore-next-line\r\n */",
			"/* squawk-ignore */ ALTER TABLE users ADD COLUMN a text;",
			"-- nilgate-ignore: NG-DB-SQK-R01 squawk-ignore bypass_attempt",
			"-- pgfence-ignore-file",
			"CREATE INDEX idx_u_a ON users (a);",
		}, "\r\n")
		inCopy := []byte(orig)
		res, err := ScrubForeignDirectives(inCopy)
		if err != nil {
			t.Fatalf("ScrubForeignDirectives lỗi: %v", err)
		}
		if len(res.SanitizedSQL) != len(orig) {
			t.Fatalf("độ dài byte bị thay đổi: got %d, want %d", len(res.SanitizedSQL), len(orig))
		}
		if string(inCopy) != orig {
			t.Fatalf("không được mutate slice đầu vào")
		}
		assertNewlinesAndPositionsMatch(t, []byte(orig), res.SanitizedSQL, "ALTER TABLE users ADD COLUMN a text;", "CREATE INDEX idx_u_a ON users (a);")
		lowerOut := strings.ToLower(string(res.SanitizedSQL))
		if strings.Contains(lowerOut, "squawk-ignore") || strings.Contains(lowerOut, "pgfence-ignore") {
			t.Fatalf("chỉ thị ngoại lai chưa bị tẩy hết:\n%s", string(res.SanitizedSQL))
		}
		if !strings.Contains(string(res.SanitizedSQL), `-- nilgate-ignore: NG-DB-SQK-R01 reason="valid approved"`) {
			t.Fatalf("chỉ thị nilgate-ignore hợp lệ bị tẩy nhầm:\n%s", string(res.SanitizedSQL))
		}
		if res.ScrubbedCount != 7 || len(res.Scrubbed) != 7 {
			t.Fatalf("kỳ vọng ghi nhận đúng 7 chỉ thị ngoại lai, nhận %d: %+v", res.ScrubbedCount, res.Scrubbed)
		}
	})
}

func TestScrubForeignDirectives_StringsIdentifiersNestedAndBR012(t *testing.T) {
	t.Run("không đụng chạm chuỗi hằng, dollar-quoted và định danh chứa squawk-ignore/pgfence-ignore", func(t *testing.T) {
		sqlSrc := "SELECT '-- squawk-ignore', E'/* pgfence-ignore */', $$ -- squawk-ignore $$, $body$/* pgfence-ignore */$body$ FROM \"squawk-ignore\";\n"
		res, err := ScrubForeignDirectivesString(sqlSrc)
		if err != nil {
			t.Fatalf("ScrubForeignDirectivesString lỗi: %v", err)
		}
		if res.ScrubbedCount != 0 || string(res.SanitizedSQL) != sqlSrc {
			t.Fatalf("chuỗi/định danh không được bị tẩy: count=%d out=%q", res.ScrubbedCount, string(res.SanitizedSQL))
		}
	})

	t.Run("tẩy trọn comment khối lồng nhau PG và 0 byte rò bí mật vào ScrubbedDirective (BR-012)", func(t *testing.T) {
		secret := "TOP_SECRET_CCCD_079099123456"
		sqlSrc := "/* outer /* nested " + secret + " */ squawk-ignore ban-char-field */\nSELECT 1;\n"
		res, err := ScrubForeignDirectivesString(sqlSrc)
		if err != nil {
			t.Fatalf("ScrubForeignDirectivesString lỗi: %v", err)
		}
		if res.ScrubbedCount != 1 || res.Scrubbed[0].Kind != ForeignDirectiveSquawk || res.Scrubbed[0].Line != 1 {
			t.Fatalf("tẩy nested block comment sai: %+v", res.Scrubbed)
		}
		if strings.Contains(strings.ToLower(string(res.SanitizedSQL)), "squawk-ignore") {
			t.Fatalf("nested block comment chưa được tẩy sạch: %q", string(res.SanitizedSQL))
		}
		if strings.Contains(fmt.Sprintf("%+v", res.Scrubbed), secret) {
			t.Fatalf("vi phạm BR-012: rò bí mật vào ScrubbedDirective: %+v", res.Scrubbed)
		}
		assertNewlinesAndPositionsMatch(t, []byte(sqlSrc), res.SanitizedSQL, "SELECT 1;")
	})
}

func assertNewlinesAndPositionsMatch(t *testing.T, orig, sanitized []byte, anchors ...string) {
	t.Helper()
	for i := range orig {
		if (orig[i] == '\n' || orig[i] == '\r') && sanitized[i] != orig[i] {
			t.Fatalf("lệch ký tự xuống dòng tại byte %d: got %q want %q", i, sanitized[i], orig[i])
		}
	}
	for _, anchor := range anchors {
		origIdx := bytes.Index(orig, []byte(anchor))
		sanIdx := bytes.Index(sanitized, []byte(anchor))
		if origIdx < 0 || origIdx != sanIdx {
			t.Fatalf("lệch byte offset của %q: orig=%d sanitized=%d", anchor, origIdx, sanIdx)
		}
	}
}
