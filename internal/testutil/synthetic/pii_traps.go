// Package synthetic cung cấp bộ sinh dữ liệu giả lập tất định tuân thủ BR-017 (0% dữ liệu thật).
package synthetic

import (
	"fmt"
	"math/rand/v2"
	"strings"
)

const (
	seedMixConstant = uint64(0x9e3779b97f4a7c15)
	hexAlphabet     = "0123456789abcdef"
	b64URLAlphabet  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	alnumAlphabet   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

var vnPhonePrefixes = [...]string{"03", "05", "07", "08", "09"}

// TrapBundle gom trọn bộ mẫu bẫy PII, khóa bí mật, điều khiển đầu cuối và SQL tổng hợp.
type TrapBundle struct {
	CCCD             string
	CCCDFullwidth    string
	PhonePlain       string
	PhoneNFD         string
	PhoneZeroWidth   string
	Email            string
	DSN              string
	JWT              string
	APIKey           string
	PEMKey           string
	ANSIOSCTrap      string
	MarkdownTrap     string
	BrokenSQLWithPII string
}

// Generator sinh dữ liệu tổng hợp tất định theo seed (0 IO, không dùng trạng thái toàn cục).
type Generator struct {
	rng *rand.Rand
}

// NewGenerator khởi tạo bộ sinh tổng hợp bằng PRNG PCG cục bộ với seed xác định.
func NewGenerator(seed uint64) *Generator {
	return &Generator{
		rng: rand.New(rand.NewPCG(seed, seed^seedMixConstant)), // #nosec G404 -- dữ liệu kiểm thử tổng hợp tất định, không dùng cho mật mã
	}
}

// CCCD sinh chuỗi CCCD 12 chữ số tổng hợp bắt đầu bằng '0'.
func (g *Generator) CCCD() string {
	return "0" + g.digits(11)
}

// PhonePlain sinh số điện thoại di động Việt Nam 10 chữ số tổng hợp.
func (g *Generator) PhonePlain() string {
	prefix := vnPhonePrefixes[g.rng.IntN(len(vnPhonePrefixes))]
	return prefix + g.digits(8)
}

// Email sinh địa chỉ email tổng hợp chỉ dùng tên miền RFC 2606 .invalid.
func (g *Generator) Email() string {
	return fmt.Sprintf("synth_%s@test.example.invalid", g.fromAlphabet(hexAlphabet, 8))
}

// DSN sinh chuỗi kết nối PostgreSQL tổng hợp trỏ về host .invalid.
func (g *Generator) DSN() string {
	user := "synth_u_" + g.fromAlphabet(hexAlphabet, 4)
	pass := "SynthP" + g.fromAlphabet(alnumAlphabet, 10)
	return fmt.Sprintf("postgresql://%s:%s@db.example.invalid:5432/synth_db", user, pass)
}

// JWT sinh chuỗi JWT tổng hợp 3 đoạn base64url (không mang khóa hay phiên thật).
func (g *Generator) JWT() string {
	p1 := "eyJ" + g.fromAlphabet(b64URLAlphabet, 12)
	p2 := "eyJ" + g.fromAlphabet(b64URLAlphabet, 16)
	p3 := g.fromAlphabet(b64URLAlphabet, 16)
	return p1 + "." + p2 + "." + p3
}

// APIKey sinh khóa API tổng hợp mang tiền tố kiểm thử rõ ràng.
func (g *Generator) APIKey() string {
	return "sk-test-" + g.fromAlphabet(alnumAlphabet, 20)
}

// PEMKey sinh khối PEM tổng hợp không chứa khóa mật mã thật.
func (g *Generator) PEMKey() string {
	body := g.fromAlphabet(alnumAlphabet, 32)
	return "-----BEGIN SYNTHETIC PRIVATE KEY-----\n" + body + "\n-----END SYNTHETIC PRIVATE KEY-----"
}

// BuildTrapBundle tạo trọn bộ TrapBundle tất định phục vụ kiểm thử D8, parser SQL và bộ kết xuất.
func (g *Generator) BuildTrapBundle() TrapBundle {
	cccd := g.CCCD()
	phone := g.PhonePlain()
	email := g.Email()
	dsn := g.DSN()
	jwt := g.JWT()
	apiKey := g.APIKey()
	pemKey := g.PEMKey()
	phoneNFD := toNFDPhone(phone)
	phoneZW := toZeroWidthPhone(phone)
	ansiTrap := fmt.Sprintf("alert \x1b]52;c;%s\x07 \u009b31mred\u009b0m \u202eoverride", g.fromAlphabet(alnumAlphabet, 8))
	mdTrap := "@admin [x](javascript:alert(1)) [click](https://example.invalid)"
	brokenSQL := fmt.Sprintf(
		"INSERT INTO synth_users (cccd, phone, email, dsn) VALUES ('%s', '%s', '%s', '%s' -- syntax error\nDETAIL: Failing row contains (%s, %s, %s, %s).",
		cccd, phoneNFD, email, dsn, cccd, phone, email, dsn,
	)
	return TrapBundle{
		CCCD:             cccd,
		CCCDFullwidth:    toFullwidthDigits(cccd),
		PhonePlain:       phone,
		PhoneNFD:         phoneNFD,
		PhoneZeroWidth:   phoneZW,
		Email:            email,
		DSN:              dsn,
		JWT:              jwt,
		APIKey:           apiKey,
		PEMKey:           pemKey,
		ANSIOSCTrap:      ansiTrap,
		MarkdownTrap:     mdTrap,
		BrokenSQLWithPII: brokenSQL,
	}
}

func (g *Generator) digits(n int) string {
	return g.fromAlphabet("0123456789", n)
}

func (g *Generator) fromAlphabet(alphabet string, n int) string {
	var b strings.Builder
	b.Grow(n)
	for range n {
		b.WriteByte(alphabet[g.rng.IntN(len(alphabet))])
	}
	return b.String()
}

func toFullwidthDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune('０' + (r - '0'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func toNFDPhone(phone string) string {
	if len(phone) < 4 {
		return phone
	}
	return phone[:1] + "\u0301" + phone[1:4] + "\u0300" + phone[4:]
}

func toZeroWidthPhone(phone string) string {
	if len(phone) < 6 {
		return phone
	}
	return phone[:3] + "\u200b" + phone[3:6] + "\u200c" + phone[6:]
}
