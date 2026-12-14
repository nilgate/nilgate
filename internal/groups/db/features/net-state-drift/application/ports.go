// Package application điều phối use case đối soát lệch trạng thái tĩnh net-state-drift (0 IO, 0 pgparse).
package application

import (
	"context"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
)

// DriftStepSpec xác định một bước migration mục tiêu cần đối soát Project_M(Apply(SQL+OOB, S_prev)) == Project_M(S_target).
type DriftStepSpec struct {
	StepTag            string
	MainSQLFile        string
	OutOfBandSQLFiles  []string
	PrevSnapshotPath   string
	TargetSnapshotPath string
	UseV1Entities      bool
	HasV1SchemaPayload bool
	PrevV1Entities     [][]byte
	TargetV1Entities   [][]byte
}

// StepSchemas chứa cặp lược đồ S_prev và S_target của một bước migration kèm cờ xác nhận có payload lược đồ hay không.
type StepSchemas struct {
	Prev             *domain.SchemaModel
	Target           *domain.SchemaModel
	HasSchemaPayload bool
}

// SQLParseFailure biểu diễn lỗi phân tích cú pháp SQL đã làm sạch (0% literal SQL theo BR-012).
type SQLParseFailure struct {
	File     string
	Line     int
	Column   int
	Category string
}

// SnapshotLoadFailure biểu diễn lỗi nạp hoặc giải mã snapshot Drizzle đã làm sạch (0% payload thô).
type SnapshotLoadFailure struct {
	Kind  string
	File  string
	Token string
}

// ApplyFailureRecord ghi nhận lỗi áp dụng lệnh DDL Lớp M có cấu trúc (0% literal SQL).
type ApplyFailureRecord struct {
	StepTag string
	File    string
	Line    int
	Kind    domain.ApplyErrorKind
	Object  string
}

// StepDriftFinding gắn một điểm lệch miền DriftItem với bước migration và tệp SQL/snapshot tương ứng.
type StepDriftFinding struct {
	StepTag      string
	MainSQLFile  string
	SnapshotFile string
	Item         domain.DriftItem
}

// DriftSourcePort là cổng trừu tượng đọc câu lệnh SQL đã trích AST và cặp lược đồ snapshot cho từng bước.
type DriftSourcePort interface {
	LoadStepSQLInputs(ctx context.Context, mainSQLFile string, outOfBandFiles []string) ([]domain.ClassifiedStatementInput, *SQLParseFailure, error)
	LoadStepSchemas(ctx context.Context, spec DriftStepSpec) (StepSchemas, *SnapshotLoadFailure, error)
}

// VerifyDriftInput là đầu vào của use case VerifyNetStateDrift.
type VerifyDriftInput struct {
	Steps []DriftStepSpec
}

// VerifyDriftOutput là đầu ra thuần khiết của use case VerifyNetStateDrift.
type VerifyDriftOutput struct {
	Findings         []StepDriftFinding
	CoverageGaps     []domain.DomainCoverageGap
	DynamicIssues    []domain.DynamicStatementDiagnostic
	ParseFailures    []SQLParseFailure
	SnapshotFailures []SnapshotLoadFailure
	ApplyFailures    []ApplyFailureRecord
	Incomplete       bool
}
