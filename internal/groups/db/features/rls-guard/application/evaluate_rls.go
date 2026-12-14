package application

import (
	"context"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/domain"
)

const (
	incompleteRLSContextCanceled = "rls guard cancelled before completion"
	incompleteRLSAdapterMissing  = "rls guard adapter unavailable"
	incompleteRLSDetectFailed    = "rls activation check failed (SQL parse or repository read error)"
	incompleteRLSBaselineFailed  = "rls baseline SQL extraction failed (SQL parse or git tree read error)"
	incompleteRLSChangeFailed    = "rls change SQL extraction failed (SQL parse or file read error)"
)

// EvaluateRLSUseCase điều phối nhận diện kích hoạt RLS, trích sự kiện lịch sử/thay đổi và chạy máy miền RLS.
type EvaluateRLSUseCase struct {
	port RLSGuardPort
}

// NewEvaluateRLSUseCase khởi tạo use case EvaluateRLSUseCase với cổng RLSGuardPort.
func NewEvaluateRLSUseCase(port RLSGuardPort) *EvaluateRLSUseCase {
	return &EvaluateRLSUseCase{port: port}
}

// Execute thực thi trọn luồng nhận diện và đánh giá NG-DB-RLS-001/002/003.
func (uc *EvaluateRLSUseCase) Execute(ctx context.Context, in EvaluateRLSInput) EvaluateRLSOutput {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return EvaluateRLSOutput{Incomplete: true, IncompleteReason: incompleteRLSContextCanceled}
	}
	if uc == nil || uc.port == nil {
		return EvaluateRLSOutput{Incomplete: true, IncompleteReason: incompleteRLSAdapterMissing}
	}

	det, err := uc.port.DetectActivation(ctx, DetectActivationInput{
		Mode:             in.Mode,
		BaseRef:          in.BaseRef,
		BaselineSQLPaths: in.BaselineSQLPaths,
		HistorySQLPaths:  in.HistorySQLPaths,
	})
	if err != nil {
		return EvaluateRLSOutput{Incomplete: true, IncompleteReason: incompleteRLSDetectFailed}
	}
	if !det.Enabled {
		return EvaluateRLSOutput{Enabled: false, ActivationReason: det.Reason}
	}

	baseEvents, changeEvents, failReason := uc.loadEvents(ctx, in)
	if failReason != "" {
		return EvaluateRLSOutput{Enabled: true, ActivationReason: det.Reason, Incomplete: true, IncompleteReason: failReason}
	}

	stateRes := domain.EvaluateFinalRLSState(domain.FinalRLSInput{
		BaselineEvents: baseEvents,
		ChangeEvents:   changeEvents,
		HasDiffScope:   in.HasDiffScope,
		ExposedSchemas: in.ExposedSchemas,
	})
	predViolations := domain.EvaluatePolicyPredicates(domain.PolicyPredicateInput{
		FinalTables:      stateRes.FinalTables,
		HasDiffScope:     in.HasDiffScope,
		ExposedSchemas:   in.ExposedSchemas,
		PublicReadTables: in.PublicReadTables,
	})

	violations := make([]domain.RLSViolation, 0, len(stateRes.Violations)+len(predViolations))
	violations = append(violations, stateRes.Violations...)
	violations = append(violations, predViolations...)
	domain.SortRLSViolations(violations)

	return EvaluateRLSOutput{
		Enabled:          true,
		ActivationReason: det.Reason,
		Violations:       violations,
	}
}

func (uc *EvaluateRLSUseCase) loadEvents(ctx context.Context, in EvaluateRLSInput) ([]domain.RLSEvent, []domain.RLSEvent, string) {
	var baseEvents []domain.RLSEvent
	var err error
	if strings.TrimSpace(in.BaseRef) != "" && len(in.BaselineSQLPaths) > 0 {
		baseEvents, err = uc.port.ExtractBaselineEvents(ctx, in.BaseRef, in.BaselineSQLPaths)
		if err != nil {
			return nil, nil, incompleteRLSBaselineFailed
		}
	}
	var changeEvents []domain.RLSEvent
	if len(in.ChangeSQLPaths) > 0 {
		changeEvents, err = uc.port.ExtractChangeEvents(ctx, in.ChangeSQLPaths)
		if err != nil {
			return nil, nil, incompleteRLSChangeFailed
		}
	}
	return baseEvents, changeEvents, ""
}
