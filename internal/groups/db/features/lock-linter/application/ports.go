package application

import (
	"context"

	"github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/domain"
)

// SanitizedSQLFile tệp SQL đã tẩy chỉ thị ngoại lai sẵn sàng gửi sang tiến trình phụ Squawk.
type SanitizedSQLFile struct {
	RelPath      string
	SanitizedSQL []byte
}

// RawLintIssue phát hiện đã giải mã sạch (0% SQL thô) từ tiến trình phụ Squawk ở tọa độ 1-based.
type RawLintIssue struct {
	File      string
	StartLine int
	EndLine   int
	Column    int
	RuleName  string
}

// SubtoolRunResult kết quả từ cổng chạy Squawk.
type SubtoolRunResult struct {
	Issues        []RawLintIssue
	MissingBinary bool
	TimedOut      bool
}

// TargetLineSpan ánh xạ dải dòng SQL sang đối tượng (Schema, Table, Operation) và metadata phân vùng/chỉ mục.
type TargetLineSpan struct {
	StartLine     int
	EndLine       int
	Schema        string
	Table         string
	Operation     string
	IndexName     string
	Columns       []string
	IsUnique      bool
	OnOnly        bool
	IsPartitioned bool
}

// LockLinterPort là cổng hạ tầng đọc tệp SQL, chạy Squawk cô lập và trích đối tượng bảng theo dòng.
type LockLinterPort interface {
	ReadSQLFile(ctx context.Context, relPath string) ([]byte, error)
	RunSquawk(ctx context.Context, files []SanitizedSQLFile) (SubtoolRunResult, error)
	ExtractTargets(sqlText string) []TargetLineSpan
}

// RunLockLinterInput dữ liệu đầu vào cho use case RunAuxiliaryLockLinter.
type RunLockLinterInput struct {
	Enabled                bool
	TargetFiles            []string
	ExplicitPolicyRules    map[string]bool
	NonDrizzleProfile      string
	KnownPartitionedTables map[string]bool
	OutOfBandDir           string
	FileStepTags           map[string]string
}

// LockLintFinding phát hiện khóa bảng đã chuẩn hóa sang danh mục 26 quy tắc NG-DB-SQK-*.
type LockLintFinding struct {
	Spec      domain.SquawkRuleSpec
	File      string
	StartLine int
	EndLine   int
	Column    int
	Schema    string
	Table     string
	Operation string
	IndexName string
	Columns   []string
	IsUnique  bool
}

// RunLockLinterOutput kết quả tổng hợp từ bộ kiểm tra khóa bảng phụ trợ Squawk.
type RunLockLinterOutput struct {
	Findings               []LockLintFinding
	NonDrizzleProfile      string
	KnownPartitionedTables map[string]bool
	OutOfBandDir           string
	FileStepTags           map[string]string
	ScrubbedCount          int
	Incomplete             bool
	IncompleteReason       string
	Err                    error
}
