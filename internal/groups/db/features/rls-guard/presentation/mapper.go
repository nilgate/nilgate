package presentation

import (
	"fmt"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/domain"
	"github.com/nilgate/nilgate/internal/report"
)

const rlsDocsURLPrefix = "https://nilgate.ap.vn/docs/rules/"

// MappedRLSResult gom danh sách Finding chuẩn report và trạng thái Incomplete từ tính năng rls-guard.
type MappedRLSResult struct {
	Findings         []report.Finding
	Incomplete       bool
	IncompleteReason string
}

// MapRLSOutput chuyển đổi kết quả EvaluateRLSOutput sang []report.Finding song ngữ en/vi (0% biểu thức SQL thô).
func MapRLSOutput(lang string, out application.EvaluateRLSOutput) MappedRLSResult {
	if out.Incomplete {
		return MappedRLSResult{
			Incomplete:       true,
			IncompleteReason: localizeRLSIncompleteReason(lang, out.IncompleteReason),
		}
	}
	if !out.Enabled || len(out.Violations) == 0 {
		return MappedRLSResult{}
	}
	findings := make([]report.Finding, 0, len(out.Violations))
	for _, v := range out.Violations {
		msg, hint := formatRLSMessageAndHint(lang, v)
		findings = append(findings, report.Finding{
			RuleID:   v.RuleID,
			Group:    "db",
			Severity: mapRLSSeverity(v.Severity),
			Location: report.Location{
				File:      v.Span.File,
				StartLine: v.Span.StartLine,
				EndLine:   max(v.Span.StartLine, v.Span.EndLine),
				Column:    v.Span.Column,
			},
			TargetObject: &report.TargetObject{
				Schema:    v.Schema,
				Table:     v.Table,
				Operation: formatRLSOperation(v),
			},
			Message:     msg,
			SafeFixHint: hint,
			DocsURL:     rlsDocsURLPrefix + strings.ToLower(v.RuleID),
		})
	}
	return MappedRLSResult{Findings: findings}
}

func mapRLSSeverity(sev string) report.Severity {
	switch sev {
	case domain.SeverityError:
		return report.SeverityError
	case domain.SeverityWarning:
		return report.SeverityWarning
	default:
		return report.SeverityInfo
	}
}

func formatRLSOperation(v domain.RLSViolation) string {
	switch v.RuleID {
	case domain.RuleIDTableMissingRLS:
		return "RLS_DISABLED"
	case domain.RuleIDPermissiveAlwaysTrue:
		if v.Command != "" {
			return "POLICY_" + string(v.Command)
		}
		return "POLICY_ALL"
	case domain.RuleIDAllPoliciesDropped:
		return "DROP_POLICY"
	default:
		return "RLS_CHECK"
	}
}

func formatRLSMessageAndHint(lang string, v domain.RLSViolation) (string, string) {
	fullTable := v.Schema + "." + v.Table
	isVI := lang == "vi"

	switch v.RuleID {
	case domain.RuleIDTableMissingRLS:
		if isVI {
			return fmt.Sprintf("Bảng %s thuộc schema phơi bày chưa bật Row Level Security (RLS) ở trạng thái cuối.", fullTable),
				fmt.Sprintf("Chạy `ALTER TABLE %s ENABLE ROW LEVEL SECURITY;` và định nghĩa chính sách phân quyền cụ thể theo người dùng/tenant.", fullTable)
		}
		return fmt.Sprintf("Table %s in an exposed schema does not have Row Level Security (RLS) enabled in its final state.", fullTable),
			fmt.Sprintf("Add `ALTER TABLE %s ENABLE ROW LEVEL SECURITY;` and define explicit least-privilege policies.", fullTable)

	case domain.RuleIDPermissiveAlwaysTrue:
		cmd := string(v.Command)
		if cmd == "" {
			cmd = string(domain.CmdAll)
		}
		if v.Severity == domain.SeverityInfo {
			if isVI {
				return fmt.Sprintf("Chính sách PERMISSIVE %q (%s) trên %s cho phép đọc công khai luôn đúng với anon/PUBLIC ngoài danh sách publicReadTables.", v.PolicyName, cmd, fullTable),
					fmt.Sprintf("Xác nhận bảng %s được phép đọc công khai rồi thêm vào `groups.db.rls.publicReadTables`, hoặc thu hẹp điều kiện USING theo quyền người dùng.", fullTable)
			}
			return fmt.Sprintf("PERMISSIVE policy %q (%s) on %s evaluates to always-true for anon/PUBLIC outside publicReadTables.", v.PolicyName, cmd, fullTable),
				fmt.Sprintf("Confirm %s is intentionally public-read and add it to `groups.db.rls.publicReadTables`, or scope the USING predicate to authorized principals.", fullTable)
		}
		if isVI {
			return fmt.Sprintf("Chính sách PERMISSIVE %q (%s) trên %s chứa điều kiện hằng luôn đúng cho vai trò công khai (anon/PUBLIC).", v.PolicyName, cmd, fullTable),
				"Thay biểu thức hằng luôn đúng bằng điều kiện kiểm tra quyền sở hữu/tenant (ví dụ `auth.uid() = user_id`) hoặc giới hạn vai trò thực thi."
		}
		return fmt.Sprintf("PERMISSIVE policy %q (%s) on %s evaluates to an always-true constant for anon/PUBLIC roles.", v.PolicyName, cmd, fullTable),
			"Replace the always-true predicate with an explicit owner/tenant check (e.g., `auth.uid() = user_id`) or restrict the policy roles."

	case domain.RuleIDAllPoliciesDropped:
		lost := joinPolicyCommands(v.LostCommands)
		if isVI {
			return fmt.Sprintf("Bảng %s đang bật RLS nhưng đã xóa sạch chính sách PERMISSIVE cho thao tác [%s] mà không tạo chính sách thay thế.", fullTable, lost),
				fmt.Sprintf("Tạo lại chính sách PERMISSIVE hợp lệ cho [%s] trên %s trong cùng migration để tránh trạng thái từ chối toàn bộ ngoài ý muốn.", lost, fullTable)
		}
		return fmt.Sprintf("RLS-enabled table %s dropped all PERMISSIVE policies for [%s] without a replacement policy in the final state.", fullTable, lost),
			fmt.Sprintf("Create replacement PERMISSIVE policies for [%s] on %s in the same change set to avoid unintended deny-all lockouts.", lost, fullTable)
	}
	return "RLS policy violation detected.", "Review the table RLS configuration and policy definitions."
}

func joinPolicyCommands(cmds []domain.PolicyCommand) string {
	parts := make([]string, 0, len(cmds))
	for _, c := range cmds {
		parts = append(parts, string(c))
	}
	return strings.Join(parts, ", ")
}

func localizeRLSIncompleteReason(lang, reason string) string {
	if lang != "vi" || reason == "" {
		return reason
	}
	switch reason {
	case "rls guard cancelled before completion":
		return "Quá trình kiểm tra RLS đã bị hủy trước khi hoàn tất"
	case "rls guard adapter unavailable":
		return "Bộ kết nối kiểm tra RLS không khả dụng"
	case "rls activation check failed (SQL parse or repository read error)":
		return "Không thể xác định điều kiện kích hoạt hồ sơ RLS (lỗi phân tích cú pháp SQL hoặc đọc kho mã nguồn)"
	case "rls baseline SQL extraction failed (SQL parse or git tree read error)":
		return "Không thể trích xuất sự kiện RLS từ lịch sử SQL nhánh chuẩn (lỗi phân tích cú pháp SQL hoặc đọc cây Git)"
	case "rls change SQL extraction failed (SQL parse or file read error)":
		return "Không thể trích xuất sự kiện RLS từ tệp SQL thay đổi (lỗi phân tích cú pháp SQL hoặc đọc tệp)"
	default:
		return reason
	}
}
