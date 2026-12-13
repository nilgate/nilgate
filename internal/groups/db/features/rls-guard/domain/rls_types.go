package domain

import (
	"slices"
	"strings"
)

const (
	// RuleIDTableMissingRLS là mã quy tắc bảng thuộc exposedSchemas chưa bật RLS ở trạng thái cuối (SPEC-012 / BR-028).
	RuleIDTableMissingRLS = "NG-DB-RLS-001"
	// RuleIDPermissiveAlwaysTrue là mã quy tắc chính sách PERMISSIVE cho phép hằng đúng với vai trò công khai (SPEC-012 / BR-028).
	RuleIDPermissiveAlwaysTrue = "NG-DB-RLS-002"
	// RuleIDAllPoliciesDropped là mã quy tắc xóa sạch chính sách PERMISSIVE trên bảng đang bật RLS mà không thay thế (SPEC-012 / BR-028).
	RuleIDAllPoliciesDropped = "NG-DB-RLS-003"

	// SeverityError biểu diễn mức nghiêm trọng lỗi chặn cho quy tắc RLS.
	SeverityError = "error"
	// SeverityWarning biểu diễn mức cảnh báo cho quy tắc RLS.
	SeverityWarning = "warning"
	// SeverityInfo biểu diễn mức thông tin cho quy tắc RLS (ví dụ SELECT công khai ngoài publicReadTables).
	SeverityInfo = "info"

	defaultSchemaName = "public"
)

// RLSEventKind phân loại sự kiện DDL liên quan đến trạng thái RLS của bảng và chính sách.
type RLSEventKind string

const (
	EventCreateTable    RLSEventKind = "create_table"
	EventDropTable      RLSEventKind = "drop_table"
	EventRenameTable    RLSEventKind = "rename_table"
	EventSetTableSchema RLSEventKind = "set_table_schema"
	EventEnableRLS      RLSEventKind = "enable_rls"
	EventDisableRLS     RLSEventKind = "disable_rls"
	EventForceRLS       RLSEventKind = "force_rls"
	EventNoForceRLS     RLSEventKind = "no_force_rls"
	EventCreatePolicy   RLSEventKind = "create_policy"
	EventAlterPolicy    RLSEventKind = "alter_policy"
	EventDropPolicy     RLSEventKind = "drop_policy"
	EventRenamePolicy   RLSEventKind = "rename_policy"
)

// PolicyCommand phân loại thao tác mục tiêu của một chính sách RLS PostgreSQL.
type PolicyCommand string

const (
	CmdAll    PolicyCommand = "ALL"
	CmdSelect PolicyCommand = "SELECT"
	CmdInsert PolicyCommand = "INSERT"
	CmdUpdate PolicyCommand = "UPDATE"
	CmdDelete PolicyCommand = "DELETE"
)

// PredicateConstantKind phân loại kết quả gấp hằng biểu thức USING / WITH CHECK cho E2-S5-T3.
type PredicateConstantKind string

const (
	PredicateNonConstant PredicateConstantKind = "non_constant"
	PredicateAlwaysTrue  PredicateConstantKind = "always_true"
	PredicateAlwaysFalse PredicateConstantKind = "always_false"
)

// SourceSpan ghi nhận tọa độ tệp nguồn của câu lệnh DDL để gắn vào chẩn đoán.
type SourceSpan struct {
	File      string
	StartLine int
	EndLine   int
	Column    int
}

// RLSEvent là sự kiện miền thuần đại diện một lệnh DDL ảnh hưởng tới bảng hoặc chính sách RLS.
type RLSEvent struct {
	Kind             RLSEventKind
	Schema           string
	Table            string
	NewSchema        string
	NewTable         string
	IsPartitionChild bool
	PolicyName       string
	NewPolicyName    string
	Restrictive      bool
	Command          PolicyCommand
	Roles            []string
	UsingExpr        string
	WithCheckExpr    string
	HasRolesUpdate   bool
	HasUsingUpdate   bool
	HasCheckUpdate   bool
	Span             SourceSpan
}

// PolicyState mô tả trạng thái cuối của một chính sách RLS còn tồn tại trên bảng.
type PolicyState struct {
	Name            string
	Permissive      bool
	Command         PolicyCommand
	Roles           []string
	UsingExpr       string
	WithCheckExpr   string
	Span            SourceSpan
	TouchedInChange bool
}

// FinalTableRLSState mô tả trạng thái RLS cuối của một bảng sau khi áp toàn bộ sự kiện DDL.
type FinalTableRLSState struct {
	Schema           string
	Table            string
	IsPartitionChild bool
	RLSEnabled       bool
	RLSForced        bool
	Policies         map[string]PolicyState
	TouchedInChange  bool
	CreateSpan       SourceSpan
	LastStateSpan    SourceSpan
}

// RLSViolation là vi phạm cấu trúc thuần (0% biểu thức SQL thô theo BR-012) từ máy mô phỏng RLS.
type RLSViolation struct {
	RuleID       string
	Severity     string
	Schema       string
	Table        string
	PolicyName   string
	Command      PolicyCommand
	LostCommands []PolicyCommand
	Span         SourceSpan
}

// FinalRLSInput là đầu vào cho máy mô phỏng trạng thái RLS cuối.
type FinalRLSInput struct {
	BaselineEvents []RLSEvent
	ChangeEvents   []RLSEvent
	HasDiffScope   bool
	ExposedSchemas []string
}

// FinalRLSResult chứa danh sách vi phạm tất định và bảng trạng thái RLS cuối cho bước kế tiếp.
type FinalRLSResult struct {
	Violations  []RLSViolation
	FinalTables map[string]FinalTableRLSState
}

var atomicPolicyCommands = []PolicyCommand{CmdSelect, CmdInsert, CmdUpdate, CmdDelete}

func normalizeIdent(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = strings.ReplaceAll(s[1:len(s)-1], `""`, `"`)
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func normalizeSchema(raw string) string {
	s := normalizeIdent(raw)
	if s == "" {
		return defaultSchemaName
	}
	return s
}

func normalizeCommand(cmd PolicyCommand) PolicyCommand {
	switch PolicyCommand(strings.ToUpper(strings.TrimSpace(string(cmd)))) {
	case CmdSelect:
		return CmdSelect
	case CmdInsert:
		return CmdInsert
	case CmdUpdate:
		return CmdUpdate
	case CmdDelete:
		return CmdDelete
	default:
		return CmdAll
	}
}

func expandCommands(cmd PolicyCommand) []PolicyCommand {
	norm := normalizeCommand(cmd)
	if norm == CmdAll {
		return atomicPolicyCommands
	}
	return []PolicyCommand{norm}
}

func buildExposedSchemaSet(schemas []string) map[string]bool {
	set := make(map[string]bool, max(1, len(schemas)))
	for _, raw := range schemas {
		if norm := normalizeIdent(raw); norm != "" {
			set[norm] = true
		}
	}
	if len(set) == 0 {
		set[defaultSchemaName] = true
	}
	return set
}

func normalizeRoles(roles []string) []string {
	if len(roles) == 0 {
		return nil
	}
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		if norm := normalizeIdent(r); norm != "" {
			out = append(out, norm)
		}
	}
	return out
}

func tableKey(schema, table string) string {
	return schema + "." + table
}

// SortRLSViolations sắp xếp vi phạm RLS tất định theo tọa độ nguồn, mã quy tắc và định danh mục tiêu.
func SortRLSViolations(violations []RLSViolation) {
	slices.SortFunc(violations, func(a, b RLSViolation) int {
		if c := strings.Compare(a.Span.File, b.Span.File); c != 0 {
			return c
		}
		if a.Span.StartLine != b.Span.StartLine {
			return a.Span.StartLine - b.Span.StartLine
		}
		if c := strings.Compare(a.RuleID, b.RuleID); c != 0 {
			return c
		}
		if c := strings.Compare(a.Schema, b.Schema); c != 0 {
			return c
		}
		if c := strings.Compare(a.Table, b.Table); c != 0 {
			return c
		}
		return strings.Compare(a.PolicyName, b.PolicyName)
	})
}
