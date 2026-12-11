package benchharness

import (
	"errors"
	"fmt"
)

const (
	// MaxNFR2FDR là trần tỷ lệ phát hiện dương tính giả (nghiêm ngặt < 2.0%) theo NFR-2.
	MaxNFR2FDR = 0.02
	// MaxNFR2IncompleteRate là trần tỷ lệ phiên INCOMPLETE (<= 5.0%) theo NFR-2.
	MaxNFR2IncompleteRate = 0.05
)

// ActualFinding biểu diễn một phát hiện thực tế từ lần chạy kiểm chứng trên một kho/kịch bản.
type ActualFinding struct {
	RuleID string
	File   string
}

// ActualRun gom kết quả đầu ra thực tế của một phiên kiểm chứng benchmark.
type ActualRun struct {
	ID       string
	Outcome  string
	Findings []ActualFinding
}

// EntryEvaluation ghi nhận số liệu TP/FP/FN và trạng thái khớp kết cục của một mẫu benchmark.
type EntryEvaluation struct {
	ID           string
	TP           int
	FP           int
	FN           int
	Incomplete   bool
	OutcomeMatch bool
}

// BenchmarkMetrics tổng hợp chỉ số Precision, Recall, FDR và tỷ lệ INCOMPLETE theo NFR-2.
type BenchmarkMetrics struct {
	TotalEntries      int
	OutcomeMatches    int
	IncompleteEntries int
	TP                int
	FP                int
	FN                int
	Precision         float64
	Recall            float64
	FDR               float64
	IncompleteRate    float64
}

type ruleFileKey struct {
	ruleID string
	file   string
}

// EvaluateRun đối khớp kết quả thực tế với nhãn ground truth theo tập (ruleId, file) và minCount.
func EvaluateRun(id string, gt GroundTruth, actual ActualRun) EntryEvaluation {
	actualCounts := make(map[ruleFileKey]int, len(actual.Findings))
	for _, f := range actual.Findings {
		actualCounts[ruleFileKey{ruleID: f.RuleID, file: f.File}]++
	}
	expectedMin := make(map[ruleFileKey]int, len(gt.ExpectedRules))
	totalExpected := 0
	for _, er := range gt.ExpectedRules {
		k := ruleFileKey{ruleID: er.RuleID, file: er.File}
		expectedMin[k] += er.MinCount
		totalExpected += er.MinCount
	}

	ev := EntryEvaluation{
		ID:           id,
		Incomplete:   actual.Outcome == "INCOMPLETE",
		OutcomeMatch: actual.Outcome == gt.ExpectedOutcome,
	}
	for k, got := range actualCounts {
		if _, expected := expectedMin[k]; !expected {
			ev.FP += got
		}
	}
	// Khi phiên bị INCOMPLETE ngoài kỳ vọng, không cộng điểm TP cho phát hiện dở dang.
	if ev.Incomplete && gt.ExpectedOutcome != "INCOMPLETE" {
		ev.TP = 0
		ev.FN = totalExpected
		return ev
	}
	for k, need := range expectedMin {
		got := actualCounts[k]
		if got >= need {
			ev.TP += got
		} else {
			ev.TP += got
			ev.FN += need - got
		}
	}
	return ev
}

// ComputeMetrics tổng hợp Precision, Recall, FDR và IncompleteRate an toàn với mẫu số 0.
func ComputeMetrics(evals []EntryEvaluation) BenchmarkMetrics {
	m := BenchmarkMetrics{TotalEntries: len(evals)}
	for _, ev := range evals {
		m.TP += ev.TP
		m.FP += ev.FP
		m.FN += ev.FN
		if ev.OutcomeMatch {
			m.OutcomeMatches++
		}
		if ev.Incomplete {
			m.IncompleteEntries++
		}
	}
	if m.TP+m.FP > 0 {
		denom := float64(m.TP + m.FP)
		m.Precision = float64(m.TP) / denom
		m.FDR = float64(m.FP) / denom
	}
	if m.TP+m.FN > 0 {
		m.Recall = float64(m.TP) / float64(m.TP+m.FN)
	}
	if m.TotalEntries > 0 {
		m.IncompleteRate = float64(m.IncompleteEntries) / float64(m.TotalEntries)
	}
	return m
}

// MeetsNFR2 xác nhận bộ chỉ số benchmark đạt ngưỡng NFR-2 (FDR < 2.0% và IncompleteRate <= 5.0%).
func MeetsNFR2(m BenchmarkMetrics) error {
	if m.TotalEntries <= 0 {
		return errors.New("không thể đánh giá NFR-2 trên tập benchmark rỗng (TotalEntries == 0)")
	}
	if m.FDR >= MaxNFR2FDR {
		return fmt.Errorf("FDR=%.4f vượt ngưỡng NFR-2 (bắt buộc < %.2f)", m.FDR, MaxNFR2FDR)
	}
	if m.IncompleteRate > MaxNFR2IncompleteRate {
		return fmt.Errorf("IncompleteRate=%.4f vượt ngưỡng NFR-2 (bắt buộc <= %.2f)", m.IncompleteRate, MaxNFR2IncompleteRate)
	}
	return nil
}
