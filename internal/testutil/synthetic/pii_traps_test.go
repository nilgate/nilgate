package synthetic

import (
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/redact"
)

func TestGeneratorDeterminismAndBR017Compliance(t *testing.T) {
	t.Run("sinh dữ liệu tổng hợp tất định 100% theo seed và khác nhau khi đổi seed", func(t *testing.T) {
		a := NewGenerator(42).BuildTrapBundle()
		b := NewGenerator(42).BuildTrapBundle()
		c := NewGenerator(99).BuildTrapBundle()
		if a != b {
			t.Fatalf("cùng seed phải sinh TrapBundle giống hệt nhau:\na=%+v\nb=%+v", a, b)
		}
		if a.CCCD == c.CCCD || a.Email == c.Email || a.DSN == c.DSN || a.JWT == c.JWT {
			t.Fatalf("khác seed phải sinh các giá trị khác nhau")
		}
	})

	t.Run("tuân thủ BR-017 và RFC 2606: email và DSN chỉ dùng tên miền .invalid, 0 dữ liệu thật", func(t *testing.T) {
		bundle := NewGenerator(2026).BuildTrapBundle()
		if !strings.HasSuffix(bundle.Email, ".invalid") {
			t.Fatalf("Email tổng hợp phải dùng tên miền RFC 2606 .invalid, nhận %q", bundle.Email)
		}
		if !strings.Contains(bundle.DSN, ".invalid:") {
			t.Fatalf("DSN tổng hợp phải dùng host .invalid, nhận %q", bundle.DSN)
		}
		if len(bundle.CCCD) != 12 || !strings.HasPrefix(bundle.CCCD, "0") {
			t.Fatalf("CCCD tổng hợp phải dài 12 số bắt đầu bằng 0, nhận %q", bundle.CCCD)
		}
		if len(bundle.PhonePlain) != 10 || !strings.HasPrefix(bundle.PhonePlain, "0") {
			t.Fatalf("PhonePlain tổng hợp phải dài 10 số VN, nhận %q", bundle.PhonePlain)
		}
		allJoined := strings.ToLower(strings.Join([]string{
			bundle.Email, bundle.DSN, bundle.BrokenSQLWithPII, bundle.MarkdownTrap,
		}, " "))
		for _, forbidden := range []string{"angen", "famizi", "gmail.com", "yahoo.com"} {
			if strings.Contains(allJoined, forbidden) {
				t.Fatalf("dữ liệu tổng hợp không được chứa chuỗi thật/nhạy cảm %q", forbidden)
			}
		}
	})
}

func TestTrapBundleNeutralizedByRedactorAndEncoders(t *testing.T) {
	t.Run("100% mẫu bẫy PII/secret/NFD/NFKC/SQL đều bị redact.New().Text che sạch thành [REDACTED:...]", func(t *testing.T) {
		bundle := NewGenerator(777).BuildTrapBundle()
		cases := map[string]struct {
			input       string
			wantRedTag  string
			mustNotKeep string
		}{
			"CCCD":          {bundle.CCCD, "[REDACTED:VN_CCCD]", bundle.CCCD},
			"CCCDFullwidth": {bundle.CCCDFullwidth, "[REDACTED:VN_CCCD]", bundle.CCCD},
			"PhonePlain":    {bundle.PhonePlain, "[REDACTED:VN_PHONE]", bundle.PhonePlain},
			"PhoneNFD":      {bundle.PhoneNFD, "[REDACTED:VN_PHONE]", bundle.PhonePlain},
			"PhoneZW":       {bundle.PhoneZeroWidth, "[REDACTED:VN_PHONE]", bundle.PhonePlain},
			"Email":         {bundle.Email, "[REDACTED:EMAIL]", bundle.Email},
			"DSN":           {bundle.DSN, "[REDACTED:DB_URI]", "db.example.invalid"},
			"JWT":           {bundle.JWT, "[REDACTED:JWT]", bundle.JWT},
			"APIKey":        {bundle.APIKey, "[REDACTED:API_KEY]", bundle.APIKey},
			"PEMKey":        {bundle.PEMKey, "[REDACTED:PRIVATE_KEY]", "BEGIN SYNTHETIC PRIVATE KEY"},
		}
		for name, tc := range cases {
			red := redact.New()
			got := red.Text(tc.input)
			if !strings.Contains(got, tc.wantRedTag) {
				t.Fatalf("mẫu %s không được che bằng %s: got=%q", name, tc.wantRedTag, got)
			}
			if tc.mustNotKeep != "" && strings.Contains(got, tc.mustNotKeep) {
				t.Fatalf("mẫu %s còn rò rỉ dữ liệu gốc %q trong %q", name, tc.mustNotKeep, got)
			}
		}

		// Kiểm tra câu SQL lỗi chứa hỗn hợp PII bị che toàn bộ (gồm cả SĐT NFD, đuôi SĐT và mật khẩu DSN).
		redSQL := redact.New().Text(bundle.BrokenSQLWithPII)
		dsnPass := strings.Split(strings.Split(bundle.DSN, "@")[0], ":")[2]
		for _, leaked := range []string{bundle.CCCD, bundle.PhonePlain, bundle.PhoneNFD, bundle.PhonePlain[4:], bundle.Email, dsnPass, "db.example.invalid"} {
			if strings.Contains(redSQL, leaked) {
				t.Fatalf("BrokenSQLWithPII sau redaction vẫn rò %q: %s", leaked, redSQL)
			}
		}
	})

	t.Run("bẫy ANSI/OSC/BiDi và Markdown @mention/javascript: bị trung hòa qua EncodeText và EncodeMarkdown", func(t *testing.T) {
		bundle := NewGenerator(777).BuildTrapBundle()
		if !strings.Contains(bundle.ANSIOSCTrap, "\x1b]") || !strings.Contains(bundle.ANSIOSCTrap, "\u202e") {
			t.Fatalf("ANSIOSCTrap phải chứa chuỗi bẫy OSC và BiDi")
		}
		cleanText := redact.EncodeText(bundle.ANSIOSCTrap)
		for _, bad := range []string{"\x1b", "\u009b", "\u202e"} {
			if strings.Contains(cleanText, bad) {
				t.Fatalf("EncodeText chưa loại bỏ ký tự điều khiển %q: %q", bad, cleanText)
			}
		}
		cleanMD := redact.EncodeMarkdown(bundle.MarkdownTrap)
		if strings.Contains(cleanMD, "@admin") || strings.Contains(strings.ToLower(cleanMD), "javascript:") {
			t.Fatalf("EncodeMarkdown chưa trung hòa @mention hoặc javascript: %q", cleanMD)
		}
	})
}
