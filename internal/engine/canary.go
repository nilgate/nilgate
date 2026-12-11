package engine

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/nilgate/nilgate/internal/config"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/redact"
	"github.com/nilgate/nilgate/internal/report"
)

// ErrCodeRedactionCanaryFailed là mã lỗi chuẩn khi chốt tự kiểm canary tại cổng xuất thất bại (SPEC-003).
const ErrCodeRedactionCanaryFailed = "ERR_REDACTION_CANARY_FAILED"

// ErrRedactionCanaryFailed là lỗi fail-closed khi CanaryGate không đạt và toàn bộ payload báo cáo bị xóa trắng.
var ErrRedactionCanaryFailed = errors.New("ERR_REDACTION_CANARY_FAILED: Output-sink redaction canary self-test failed; report payload suppressed fail-closed.")

var ruleModeCeilings = map[string]config.Mode{
	config.RulePolicyTamper: config.ModeAdvisory, // NG-CORE-POL-001 chỉ được tối đa ở mức advisory (SDD §3)
}

// ClampRuleMode kẹp chế độ cưỡng chế của một quy tắc không vượt quá modeCeiling theo thứ tự off < advisory < blocking.
func ClampRuleMode(ruleID string, configured config.Mode) config.Mode {
	normalized := normalizeRuleMode(configured)
	ceiling, ok := ruleModeCeilings[ruleID]
	if !ok {
		ceiling = config.ModeBlocking
	}
	if modeRank(normalized) > modeRank(ceiling) {
		return ceiling
	}
	return normalized
}

func normalizeRuleMode(m config.Mode) config.Mode {
	switch m {
	case config.ModeOff, config.ModeAdvisory, config.ModeBlocking:
		return m
	default:
		return config.ModeAdvisory
	}
}

func modeRank(m config.Mode) int {
	switch m {
	case config.ModeOff:
		return 0
	case config.ModeAdvisory:
		return 1
	case config.ModeBlocking:
		return 2
	default:
		return 1
	}
}

// defaultCanaryCheck kiểm tra VerifyCanary và chạy phép thử tuần tự hóa thực tế trên đủ 4 kênh xuất
// (JSON, SARIF, Text, Markdown) với gói mẫu bẫy tổng hợp để xác nhận 0 byte bẫy lọt ra ngoài (BR-013, BR-017).
func defaultCanaryCheck(_ *redact.Redactor, _ *report.EvidenceReport) bool {
	if !redact.VerifyCanary() {
		return false
	}
	probeRep := buildCanaryProbeReport()

	jsonBytes, err := json.Marshal(probeRep)
	if err != nil {
		return false
	}
	sarifBytes, err := report.RenderSARIF(probeRep)
	if err != nil {
		return false
	}
	txt := report.RenderText(probeRep, "en")
	md := report.RenderMarkdown(probeRep, "en", "canary")

	needles := []string{"079099123456", "912", "canary.probe@corp.vn", "ProbePass99", "db.probe", "52;c;", "\u202e"}
	for _, sink := range []string{string(jsonBytes), string(sarifBytes), txt, md} {
		for _, needle := range needles {
			if strings.Contains(sink, needle) {
				return false
			}
		}
	}
	lowerMD := strings.ToLower(md)
	return !strings.Contains(lowerMD, "@admin") && !strings.Contains(lowerMD, "javascript:")
}

func buildCanaryProbeReport() *report.EvidenceReport {
	probeRed := redact.New()
	probeFinding := report.Finding{
		RuleID:            "NG-CORE-CANARY",
		Group:             "core",
		Severity:          report.SeverityInfo,
		Mode:              string(config.ModeAdvisory),
		Location:          report.Location{File: "synthetic/canary.sql", StartLine: 1},
		Message:           "Canary 079099123456 SĐT 0\u0301912\u200b345\u200c678 canary.probe@corp.vn postgresql://probe_u:ProbePass99@db.probe/app \x1b]52;c;UHJvYmU=\u202e",
		SafeFixHint:       "@admin [x](javascript:alert(1))",
		SuppressionReason: "@sec-team [y](javascript:void(0))",
	}
	redactFinding(&probeFinding, probeRed)
	probeRep := &report.EvidenceReport{
		SchemaVersion:    report.SchemaVersion,
		RunID:            "run_canary",
		ToolVersion:      "canary",
		PolicyDigest:     "sha256:canary",
		PolicySource:     "default",
		Status:           report.StatusPass,
		ExitCode:         exitcode.Pass,
		IncompleteReason: redact.EncodeJSONText(probeRed.Text("probe postgresql://probe_u:ProbePass99@db.probe/app")),
		Findings:         []report.Finding{probeFinding},
		CoverageGaps:     make([]report.CoverageGap, 0, 1),
		NewSuppressions: []report.NewSuppression{{
			RuleID:   "NG-CORE-CANARY",
			Location: report.Location{File: "synthetic/canary.sql", StartLine: 1},
			Reason:   redact.EncodeJSONText(probeRed.Text("canary.probe@corp.vn @admin [x](javascript:alert(1))")),
			State:    "pending",
		}},
		Redaction: redact.Summary{PolicyVersion: redact.PolicyVersion, CanaryPassed: true},
	}
	applyGroupCoverageGaps([]report.CoverageGap{{
		Category:  "outOfModel",
		RuleID:    "NG-CORE-CANARY",
		Location:  report.Location{File: "synthetic/canary.sql", StartLine: 2},
		Construct: "CREATE_TRIGGER",
		Detail:    "gap 079099123456 \x1b]52;c;UHJvYmU=\u202e",
	}}, probeRed, probeRep)
	return probeRep
}
