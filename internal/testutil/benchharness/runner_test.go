package benchharness

import (
	"math"
	"testing"
)

func TestBenchmarkMetricsAndNFR2Thresholds(t *testing.T) {
	t.Run("EvaluateRun và ComputeMetrics tính chuẩn TP/FP/FN/OutcomeMatches/Precision/Recall/FDR/IncompleteRate", func(t *testing.T) {
		gt := GroundTruth{
			ExpectedOutcome: "FAIL",
			ExpectedRules: []ExpectedRule{
				{RuleID: "NG-DB-SQK-R01", File: "drizzle/0001.sql", MinCount: 1, Note: "index"},
				{RuleID: "NG-DB-SQK-L01", File: "drizzle/0001.sql", MinCount: 1, Note: "lock"},
			},
			Notes: "2 quy tắc kỳ vọng",
		}
		evExact := EvaluateRun("case-1", gt, ActualRun{
			ID: "case-1", Outcome: "FAIL",
			Findings: []ActualFinding{
				{RuleID: "NG-DB-SQK-R01", File: "drizzle/0001.sql"},
				{RuleID: "NG-DB-SQK-L01", File: "drizzle/0001.sql"},
			},
		})
		if evExact.TP != 2 || evExact.FP != 0 || evExact.FN != 0 || !evExact.OutcomeMatch || evExact.Incomplete {
			t.Fatalf("đối khớp chính xác sai: %+v", evExact)
		}

		evMixed := EvaluateRun("case-2", gt, ActualRun{
			ID: "case-2", Outcome: "FAIL",
			Findings: []ActualFinding{
				{RuleID: "NG-DB-SQK-R01", File: "drizzle/0001.sql"},
				{RuleID: "NG-DB-RLS-001", File: "drizzle/0001.sql"},
			},
		})
		if evMixed.TP != 1 || evMixed.FP != 1 || evMixed.FN != 1 {
			t.Fatalf("đối khớp lệch 1 TP / 1 FP / 1 FN sai: %+v", evMixed)
		}

		var passEvals []EntryEvaluation
		for i := range 50 {
			passEvals = append(passEvals, EntryEvaluation{ID: "ok", TP: 2, FP: 0, FN: 0, OutcomeMatch: i != 0, Incomplete: i == 0})
		}
		m := ComputeMetrics(passEvals)
		if m.TotalEntries != 50 || m.OutcomeMatches != 49 || m.IncompleteEntries != 1 || m.FDR != 0 || m.Precision != 1 || m.Recall != 1 {
			t.Fatalf("ComputeMetrics chuẩn sai: %+v", m)
		}
		if err := MeetsNFR2(m); err != nil {
			t.Fatalf("mẫu đạt NFR-2 (FDR=0, Incomplete=2%%) phải PASS: %v", err)
		}
	})
}

func TestEvaluateRunEdgeCasesAndZeroDenominators(t *testing.T) {
	t.Run("got > minCount giữ đẳng thức TP + FP == len(actual.Findings) và tính đúng FDR", func(t *testing.T) {
		gt := GroundTruth{
			ExpectedOutcome: "FAIL",
			ExpectedRules:   []ExpectedRule{{RuleID: "NG-DB-SQK-R01", File: "drizzle/0001.sql", MinCount: 2, Note: "2 index"}},
			Notes:           "tối thiểu 2 vi phạm R01",
		}
		actual := ActualRun{
			ID: "multi-hit", Outcome: "FAIL",
			Findings: []ActualFinding{
				{RuleID: "NG-DB-SQK-R01", File: "drizzle/0001.sql"},
				{RuleID: "NG-DB-SQK-R01", File: "drizzle/0001.sql"},
				{RuleID: "NG-DB-SQK-R01", File: "drizzle/0001.sql"},
				{RuleID: "NG-DB-RLS-001", File: "drizzle/0001.sql"},
			},
		}
		ev := EvaluateRun("multi-hit", gt, actual)
		if ev.TP != 3 || ev.FP != 1 || ev.FN != 0 || ev.TP+ev.FP != len(actual.Findings) {
			t.Fatalf("got > minCount phải giữ TP=3, FP=1, TP+FP==4, nhận %+v", ev)
		}
		m := ComputeMetrics([]EntryEvaluation{ev})
		if math.Abs(m.FDR-0.25) > 1e-9 || m.OutcomeMatches != 1 {
			t.Fatalf("FDR với TP=3/FP=1 phải bằng 0.25, nhận %+v", m)
		}
	})

	t.Run("actual INCOMPLETE trên kho FAIL bắt buộc TP=0, FN=tổng expectedMin, và mẫu số 0 không sinh NaN/Inf", func(t *testing.T) {
		gt := GroundTruth{
			ExpectedOutcome: "FAIL",
			ExpectedRules: []ExpectedRule{
				{RuleID: "NG-DB-SQK-R01", File: "drizzle/0001.sql", MinCount: 2, Note: "index"},
				{RuleID: "NG-DB-SQK-L01", File: "drizzle/0001.sql", MinCount: 1, Note: "lock"},
			},
			Notes: "kỳ vọng FAIL tổng 3 phát hiện",
		}
		ev := EvaluateRun("inc-unexpected", gt, ActualRun{
			ID: "inc-unexpected", Outcome: "INCOMPLETE",
			Findings: []ActualFinding{
				{RuleID: "NG-DB-SQK-R01", File: "drizzle/0001.sql"},
				{RuleID: "NG-DB-RLS-001", File: "drizzle/0001.sql"},
			},
		})
		if ev.TP != 0 || ev.FN != 3 || ev.FP != 1 || !ev.Incomplete || ev.OutcomeMatch {
			t.Fatalf("INCOMPLETE ngoài kỳ vọng phải cho TP=0, FN=3, FP=1, Incomplete=true, OutcomeMatch=false, nhận %+v", ev)
		}

		// Mẫu số 0 (toàn mẫu PASS không phát hiện gì): Precision/Recall/FDR không được NaN/Inf.
		zeroM := ComputeMetrics([]EntryEvaluation{{ID: "clean-pass", OutcomeMatch: true}})
		for _, v := range []float64{zeroM.Precision, zeroM.Recall, zeroM.FDR, zeroM.IncompleteRate} {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				t.Fatalf("mẫu số 0 không được sinh NaN/Inf: %+v", zeroM)
			}
		}
		if err := MeetsNFR2(zeroM); err != nil {
			t.Fatalf("tập toàn mẫu PASS sạch (0 FP, 0 INCOMPLETE) phải đạt NFR-2: %v", err)
		}
	})
}

func TestMeetsNFR2ThresholdRejections(t *testing.T) {
	t.Run("MeetsNFR2 từ chối ca rỗng, ca biên FDR == 0.02 và ca IncompleteRate == 0.06", func(t *testing.T) {
		if err := MeetsNFR2(ComputeMetrics(nil)); err == nil {
			t.Fatalf("TotalEntries == 0 phải fail MeetsNFR2")
		}
		// Biên FDR == 0.02 (1 FP / 50 tổng phát hiện) -> phải FAIL vì NFR-2 yêu cầu FDR < 0.02.
		fdrBoundary := ComputeMetrics([]EntryEvaluation{{ID: "b", TP: 49, FP: 1}})
		if err := MeetsNFR2(fdrBoundary); err == nil {
			t.Fatalf("FDR == 0.02 phải fail MeetsNFR2 (yêu cầu chặt < 2.0%%)")
		}
		// IncompleteRate == 0.06 (3/50) -> phải FAIL vì NFR-2 yêu cầu <= 5.0%.
		var incFail []EntryEvaluation
		for i := range 50 {
			incFail = append(incFail, EntryEvaluation{ID: "i", TP: 1, Incomplete: i < 3})
		}
		if err := MeetsNFR2(ComputeMetrics(incFail)); err == nil {
			t.Fatalf("IncompleteRate == 0.06 phải fail MeetsNFR2 (yêu cầu <= 5.0%%)")
		}
	})
}
