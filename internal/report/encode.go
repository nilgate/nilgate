package report

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/nilgate/nilgate/internal/redact"
)

// StripANSI ủy quyền cho redact.EncodeText để loại bỏ ANSI/OSC/C0/C1/BiDi trên kênh xuất text và SARIF.
func StripANSI(s string) string {
	return redact.EncodeText(s)
}

// EscapeMarkdown ủy quyền cho redact.EncodeMarkdown để thoát HTML, @mention, liên kết và bảng Markdown.
func EscapeMarkdown(s string) string {
	return redact.EncodeMarkdown(s)
}

// TargetMarkerHash sinh mã băm hex ngắn ổn định cho đánh dấu bình luận PR monorepo:
// <!-- nilgate-report:id=<hash> -->
func TargetMarkerHash(target string) string {
	if strings.TrimSpace(target) == "" {
		target = "default"
	}
	sum := sha256.Sum256([]byte(target))
	return hex.EncodeToString(sum[:8])
}
