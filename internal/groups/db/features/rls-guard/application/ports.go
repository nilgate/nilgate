package application

import (
	"context"

	"github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/domain"
)

// RLSActivation mô tả kết quả nhận diện kích hoạt hồ sơ RLS ở cổng hạ tầng.
type RLSActivation struct {
	Enabled bool
	Reason  string
}

// DetectActivationInput là tham số truyền xuống cổng hạ tầng để quyết định bật/tắt RLS.
type DetectActivationInput struct {
	Mode             string
	BaseRef          string
	BaselineSQLPaths []string
	HistorySQLPaths  []string
}

// RLSGuardPort là cổng hạ tầng cho tính năng rls-guard (0 phụ thuộc ngược vào infrastructure/presentation).
type RLSGuardPort interface {
	DetectActivation(ctx context.Context, in DetectActivationInput) (RLSActivation, error)
	ExtractBaselineEvents(ctx context.Context, baseRef string, paths []string) ([]domain.RLSEvent, error)
	ExtractChangeEvents(ctx context.Context, paths []string) ([]domain.RLSEvent, error)
}

// EvaluateRLSInput là đầu vào cho use case đánh giá trạng thái RLS cuối và biểu thức chính sách.
type EvaluateRLSInput struct {
	Mode             string
	BaseRef          string
	HasDiffScope     bool
	ExposedSchemas   []string
	PublicReadTables []string
	BaselineSQLPaths []string
	HistorySQLPaths  []string
	ChangeSQLPaths   []string
}

// EvaluateRLSOutput là kết quả thuần của use case EvaluateRLSUseCase.
type EvaluateRLSOutput struct {
	Enabled          bool
	ActivationReason string
	Violations       []domain.RLSViolation
	Incomplete       bool
	IncompleteReason string
}
