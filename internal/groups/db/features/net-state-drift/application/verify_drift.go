package application

import (
	"context"
	"errors"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
)

// VerifyNetStateDrift điều phối đối soát lệch trạng thái tĩnh giữa chuỗi .sql (+ outOfBandDir) và snapshot Drizzle.
type VerifyNetStateDrift struct {
	source DriftSourcePort
}

// NewVerifyNetStateDrift khởi tạo use case VerifyNetStateDrift với cổng DriftSourcePort.
func NewVerifyNetStateDrift(source DriftSourcePort) *VerifyNetStateDrift {
	return &VerifyNetStateDrift{source: source}
}

// Execute chạy phân lớp M/O/U, áp dụng DDL và so khớp chiếu miền M cho từng bước mục tiêu.
func (uc *VerifyNetStateDrift) Execute(ctx context.Context, in VerifyDriftInput) VerifyDriftOutput {
	out := VerifyDriftOutput{
		Findings:         []StepDriftFinding{},
		CoverageGaps:     []domain.DomainCoverageGap{},
		DynamicIssues:    []domain.DynamicStatementDiagnostic{},
		ParseFailures:    []SQLParseFailure{},
		SnapshotFailures: []SnapshotLoadFailure{},
		ApplyFailures:    []ApplyFailureRecord{},
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		out.Incomplete = true
		return out
	}
	if len(in.Steps) == 0 {
		return out
	}
	if uc == nil || uc.source == nil {
		out.Incomplete = true
		return out
	}

	for _, step := range in.Steps {
		if ctx.Err() != nil {
			out.Incomplete = true
			return out
		}
		uc.verifySingleStep(ctx, step, &out)
	}
	return out
}

func (uc *VerifyNetStateDrift) verifySingleStep(ctx context.Context, step DriftStepSpec, out *VerifyDriftOutput) {
	sqlInputs, parseFail, err := uc.source.LoadStepSQLInputs(ctx, step.MainSQLFile, step.OutOfBandSQLFiles)
	if err != nil {
		out.Incomplete = true
		return
	}
	if parseFail != nil {
		out.ParseFailures = append(out.ParseFailures, *parseFail)
		out.Incomplete = true
		return
	}

	schemas, snapFail, err := uc.source.LoadStepSchemas(ctx, step)
	if err != nil {
		out.Incomplete = true
		return
	}
	if snapFail != nil {
		out.SnapshotFailures = append(out.SnapshotFailures, *snapFail)
		out.Incomplete = true
		return
	}

	if !schemas.HasSchemaPayload {
		classifyWithoutSchemaPayload(sqlInputs, out)
		return
	}

	evalRes, applyErr := domain.EvaluateClassifiedStatements(schemas.Prev, sqlInputs)
	out.CoverageGaps = append(out.CoverageGaps, evalRes.CoverageGaps...)
	if evalRes.Incomplete {
		out.DynamicIssues = append(out.DynamicIssues, evalRes.DynamicIssues...)
		out.Incomplete = true
		return
	}
	if applyErr != nil {
		out.ApplyFailures = append(out.ApplyFailures, buildApplyFailureRecord(step, applyErr))
		out.Incomplete = true
		return
	}

	diff := domain.ProjectAndDiff(evalRes.FinalState, schemas.Target)
	for _, item := range diff.Items {
		out.Findings = append(out.Findings, StepDriftFinding{
			StepTag:      step.StepTag,
			MainSQLFile:  step.MainSQLFile,
			SnapshotFile: step.TargetSnapshotPath,
			Item:         item,
		})
	}
}

func classifyWithoutSchemaPayload(inputs []domain.ClassifiedStatementInput, out *VerifyDriftOutput) {
	for _, in := range inputs {
		res := domain.ClassifyStatement(in)
		if res.Class == domain.ClassOutOfModel && res.CoverageGap != nil {
			out.CoverageGaps = append(out.CoverageGaps, *res.CoverageGap)
		}
		if res.Class == domain.ClassUnknownDynamic && res.DynamicIssue != nil {
			out.DynamicIssues = append(out.DynamicIssues, *res.DynamicIssue)
			out.Incomplete = true
		}
	}
}

func buildApplyFailureRecord(step DriftStepSpec, err error) ApplyFailureRecord {
	var ae *domain.ApplyError
	if errors.As(err, &ae) {
		return ApplyFailureRecord{
			StepTag: step.StepTag,
			File:    step.MainSQLFile,
			Line:    ae.Line,
			Kind:    ae.Kind,
			Object:  ae.Object,
		}
	}
	return ApplyFailureRecord{
		StepTag: step.StepTag,
		File:    step.MainSQLFile,
		Kind:    domain.ErrUnsupportedDDLAction,
	}
}
