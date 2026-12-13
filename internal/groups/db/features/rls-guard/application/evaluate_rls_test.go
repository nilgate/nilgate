package application

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/domain"
)

type stubRLSPort struct {
	activation   RLSActivation
	detectErr    error
	baseEvents   []domain.RLSEvent
	baseErr      error
	changeEvents []domain.RLSEvent
	changeErr    error
	extractCalls int
}

func (s *stubRLSPort) DetectActivation(_ context.Context, _ DetectActivationInput) (RLSActivation, error) {
	return s.activation, s.detectErr
}

func (s *stubRLSPort) ExtractBaselineEvents(_ context.Context, _ string, _ []string) ([]domain.RLSEvent, error) {
	s.extractCalls++
	return s.baseEvents, s.baseErr
}

func (s *stubRLSPort) ExtractChangeEvents(_ context.Context, _ []string) ([]domain.RLSEvent, error) {
	s.extractCalls++
	return s.changeEvents, s.changeErr
}

func TestEvaluateRLSUseCase_InactiveAndFailures(t *testing.T) {
	t.Run("khi ho so RLS tat thi tra 0 vi pham va khong trich AST", func(t *testing.T) {
		port := &stubRLSPort{activation: RLSActivation{Enabled: false, Reason: "inactive"}}
		out := NewEvaluateRLSUseCase(port).Execute(context.Background(), EvaluateRLSInput{Mode: "auto"})
		if out.Enabled || out.Incomplete || len(out.Violations) != 0 || port.extractCalls != 0 {
			t.Fatalf("kỳ vọng không kích hoạt và 0 lần gọi extract, nhận %+v (calls=%d)", out, port.extractCalls)
		}
	})

	t.Run("loi DetectActivation hoac trich AST chuyen ve Incomplete voi ly do tinh 0% PII", func(t *testing.T) {
		pii := "RAW_SECRET_9911"
		port := &stubRLSPort{detectErr: errors.New("boom " + pii)}
		out := NewEvaluateRLSUseCase(port).Execute(context.Background(), EvaluateRLSInput{Mode: "auto"})
		if !out.Incomplete || out.IncompleteReason == "" || strings.Contains(out.IncompleteReason, pii) {
			t.Fatalf("lỗi detect phải trả Incomplete với lý do tĩnh 0%% PII, nhận %+v", out)
		}

		portBase := &stubRLSPort{activation: RLSActivation{Enabled: true, Reason: "history_sql"}, baseErr: errors.New("bad " + pii)}
		outBase := NewEvaluateRLSUseCase(portBase).Execute(context.Background(), EvaluateRLSInput{
			Mode: "auto", BaseRef: "main", BaselineSQLPaths: []string{"0000.sql"},
		})
		if !outBase.Incomplete || strings.Contains(outBase.IncompleteReason, pii) {
			t.Fatalf("lỗi trích baseline phải trả Incomplete 0%% PII, nhận %+v", outBase)
		}

		portCh := &stubRLSPort{activation: RLSActivation{Enabled: true, Reason: "policy_on"}, changeErr: errors.New("bad " + pii)}
		outCh := NewEvaluateRLSUseCase(portCh).Execute(context.Background(), EvaluateRLSInput{
			Mode: "on", ChangeSQLPaths: []string{"0001.sql"},
		})
		if !outCh.Incomplete || strings.Contains(outCh.IncompleteReason, pii) {
			t.Fatalf("lỗi trích change phải trả Incomplete 0%% PII, nhận %+v", outCh)
		}
	})

	t.Run("nil port hoac context huy tra Incomplete", func(t *testing.T) {
		outNil := NewEvaluateRLSUseCase(nil).Execute(context.Background(), EvaluateRLSInput{})
		if !outNil.Incomplete {
			t.Fatalf("nil port phải trả Incomplete: %+v", outNil)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		outCtx := NewEvaluateRLSUseCase(&stubRLSPort{}).Execute(ctx, EvaluateRLSInput{})
		if !outCtx.Incomplete {
			t.Fatalf("context hủy phải trả Incomplete: %+v", outCtx)
		}
	})
}

func TestEvaluateRLSUseCase_CombinedTC029AndTC030(t *testing.T) {
	port := &stubRLSPort{
		activation: RLSActivation{Enabled: true, Reason: "supabase_config"},
		baseEvents: []domain.RLSEvent{
			{Kind: domain.EventCreateTable, Table: "orders", Span: domain.SourceSpan{File: "0000.sql", StartLine: 1}},
			{Kind: domain.EventEnableRLS, Table: "orders", Span: domain.SourceSpan{File: "0000.sql", StartLine: 2}},
		},
		changeEvents: []domain.RLSEvent{
			{Kind: domain.EventCreateTable, Table: "invoices", Span: domain.SourceSpan{File: "0001.sql", StartLine: 3}},
			{Kind: domain.EventCreatePolicy, Table: "orders", PolicyName: "open_all", Command: domain.CmdAll, Roles: []string{"anon"}, UsingExpr: "true", Span: domain.SourceSpan{File: "0001.sql", StartLine: 9}},
		},
	}

	out := NewEvaluateRLSUseCase(port).Execute(context.Background(), EvaluateRLSInput{
		Mode:             "auto",
		BaseRef:          "main",
		HasDiffScope:     true,
		ExposedSchemas:   []string{"public"},
		BaselineSQLPaths: []string{"0000.sql"},
		ChangeSQLPaths:   []string{"0001.sql"},
	})
	if !out.Enabled || out.Incomplete || len(out.Violations) != 2 {
		t.Fatalf("kỳ vọng Enabled=true và đúng 2 vi phạm (RLS-001 + RLS-002), nhận %+v", out)
	}
	if out.Violations[0].RuleID != domain.RuleIDTableMissingRLS || out.Violations[1].RuleID != domain.RuleIDPermissiveAlwaysTrue {
		t.Fatalf("thứ tự vi phạm hợp nhất không khớp: %+v", out.Violations)
	}
}
