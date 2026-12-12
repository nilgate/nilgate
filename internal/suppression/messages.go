package suppression

import (
	"strings"

	"github.com/nilgate/nilgate/internal/report"
)

const (
	// RuleSuppressionInvalid là mã quy tắc khi chỉ thị nilgate-ignore sai ngữ pháp, chứa *, mã lạ hoặc quá hạn.
	RuleSuppressionInvalid = "NG-CORE-SUP-001"
	// SuppressionInvalidDocsURL là đường dẫn tài liệu chuẩn của NG-CORE-SUP-001.
	SuppressionInvalidDocsURL = "https://nilgate.ap.vn/docs/rules/ng-core-sup-001"
)

type localizedCopy struct {
	en string
	vi string
}

var invalidSuppressionFixHint = localizedCopy{
	en: `Use closed syntax: -- nilgate-ignore: <RULE_ID> reason="<non-empty>" [until=YYYY-MM-DD] without wildcards.`,
	vi: `Dùng ngữ pháp đóng: -- nilgate-ignore: <RULE_ID> reason="<không rỗng>" [until=YYYY-MM-DD], không dùng ký tự đại diện *.`,
}

var invalidSuppressionMessages = map[string]localizedCopy{
	"missing_rule":       {en: "Invalid nilgate-ignore directive: missing rule ID.", vi: "Chỉ thị nilgate-ignore không hợp lệ: thiếu mã quy tắc."},
	"wildcard_forbidden": {en: "Invalid nilgate-ignore directive: wildcard '*' is forbidden.", vi: "Chỉ thị nilgate-ignore không hợp lệ: cấm sử dụng ký tự đại diện '*'."},
	"invalid_rule_id":    {en: "Invalid nilgate-ignore directive: malformed rule ID.", vi: "Chỉ thị nilgate-ignore không hợp lệ: định dạng mã quy tắc không hợp lệ."},
	"unregistered_rule":  {en: "Invalid nilgate-ignore directive: rule ID is not registered.", vi: "Chỉ thị nilgate-ignore không hợp lệ: mã quy tắc chưa được đăng ký."},
	"missing_reason":     {en: "Invalid nilgate-ignore directive: mandatory reason=\"...\" attribute is missing.", vi: "Chỉ thị nilgate-ignore không hợp lệ: thiếu thuộc tính bắt buộc reason=\"...\"."},
	"empty_reason":       {en: "Invalid nilgate-ignore directive: reason cannot be empty.", vi: "Chỉ thị nilgate-ignore không hợp lệ: trường reason không được để trống."},
	"unclosed_reason":    {en: "Invalid nilgate-ignore directive: reason must be a properly closed quoted string.", vi: "Chỉ thị nilgate-ignore không hợp lệ: chuỗi reason chưa đóng ngoặc kép hợp lệ."},
	"unknown_attr":       {en: "Invalid nilgate-ignore directive: unrecognized attribute.", vi: "Chỉ thị nilgate-ignore không hợp lệ: chứa thuộc tính không được hỗ trợ."},
	"duplicate_attr":     {en: "Invalid nilgate-ignore directive: duplicate attribute.", vi: "Chỉ thị nilgate-ignore không hợp lệ: thuộc tính bị khai báo trùng lặp."},
	"unexpected_token":   {en: "Invalid nilgate-ignore directive: unexpected trailing token.", vi: "Chỉ thị nilgate-ignore không hợp lệ: có thành phần dư thừa sai cú pháp."},
	"invalid_until":      {en: "Invalid nilgate-ignore directive: until must be a valid ISO date (YYYY-MM-DD).", vi: "Chỉ thị nilgate-ignore không hợp lệ: ngày until phải đúng định dạng ISO (YYYY-MM-DD)."},
	"expired_until":      {en: "Invalid nilgate-ignore directive: until date has expired.", vi: "Chỉ thị nilgate-ignore không hợp lệ: ngày hết hạn until đã quá hạn."},
}

func newInvalidSuppressionFinding(fileRelPath string, line int, errCode, lang string) report.Finding {
	msgCopy, ok := invalidSuppressionMessages[errCode]
	if !ok {
		msgCopy = invalidSuppressionMessages["unexpected_token"]
	}
	return report.Finding{
		RuleID:      RuleSuppressionInvalid,
		Group:       "core",
		Severity:    report.SeverityError,
		Location:    report.Location{File: fileRelPath, StartLine: line},
		Message:     pickMessage(msgCopy, lang),
		SafeFixHint: pickMessage(invalidSuppressionFixHint, lang),
		DocsURL:     SuppressionInvalidDocsURL,
	}
}

func pickMessage(c localizedCopy, lang string) string {
	if strings.EqualFold(lang, "vi") {
		return c.vi
	}
	return c.en
}
