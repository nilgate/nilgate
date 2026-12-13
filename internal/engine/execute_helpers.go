package engine

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/nilgate/nilgate/internal/config"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/gitdiff"
	"github.com/nilgate/nilgate/internal/redact"
	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/suppression"
	"github.com/nilgate/nilgate/internal/version"
)

// resolveEffectiveLang chọn ngôn ngữ hiển thị hiệu lực (ưu tiên cờ CLI nếu được truyền, sau đó đến cấu hình).
func resolveEffectiveLang(cliLang, cfgLang string) (string, error) {
	lang := strings.TrimSpace(cliLang)
	if lang == "" {
		lang = strings.TrimSpace(cfgLang)
	}
	if lang == "" {
		lang = "en"
	}
	if lang != "en" && lang != "vi" {
		return "", fmt.Errorf("%s: unsupported lang %q (supported: en, vi)", config.ErrConfigSchemaInvalid, lang)
	}
	return lang, nil
}

// newEvidenceReport khởi tạo cấu trúc báo cáo EvidenceReport.v0 với siêu dữ liệu đầu phiên.
func newEvidenceReport(now time.Time, loaded *config.LoadedConfig, baseRef string, groups []string, lang string) *report.EvidenceReport {
	return &report.EvidenceReport{
		SchemaVersion:   report.SchemaVersion,
		RunID:           newRunID(),
		ToolVersion:     version.Version,
		GeneratedAt:     now.Format(time.RFC3339),
		PolicyDigest:    loaded.PolicyDigest,
		PolicySource:    loaded.PolicySource,
		SourceContext:   report.DetectSourceContext(baseRef),
		Status:          report.StatusPass,
		ExitCode:        exitcode.Pass,
		Groups:          append([]string(nil), groups...),
		Findings:        make([]report.Finding, 0),
		CoverageGaps:    make([]report.CoverageGap, 0),
		NewSuppressions: make([]report.NewSuppression, 0),
		Attestation:     report.Attestation{State: "unsigned"},
		EffectiveLang:   lang,
	}
}

// appendTamperFinding áp EffectiveMode + kẹp modeCeiling, bản địa hóa và đưa NG-CORE-POL-001 qua bộ che lọc.
func appendTamperFinding(rep *report.EvidenceReport, finding *report.Finding, cfg config.Config, lang string, red *redact.Redactor) {
	if finding == nil {
		return
	}
	tf := *finding
	mode := ClampRuleMode(tf.RuleID, cfg.EffectiveMode(tf.RuleID))
	if mode == config.ModeOff {
		return
	}
	tf.Mode = string(mode)
	config.LocalizePolicyTamperFinding(&tf, lang)
	redactFinding(&tf, red)
	rep.Findings = append(rep.Findings, tf)
}

// redactFinding đảm bảo mọi trường chuỗi của Finding (gồm cả TargetObject) đi qua bộ che lọc D8.
func redactFinding(f *report.Finding, red *redact.Redactor) {
	f.RuleID = redact.EncodeJSONText(red.Text(f.RuleID))
	f.Message = redact.EncodeJSONText(red.Text(f.Message))
	f.SafeFixHint = redact.EncodeJSONText(red.Text(f.SafeFixHint))
	f.ImpactEstimate = redact.EncodeJSONText(red.Text(f.ImpactEstimate))
	f.SuppressionReason = redact.EncodeJSONText(red.Text(f.SuppressionReason))
	f.Location.File = redact.EncodeJSONText(red.Text(f.Location.File))
	if f.TargetObject != nil {
		cp := *f.TargetObject
		cp.Schema = redact.EncodeJSONText(red.Text(cp.Schema))
		cp.Table = redact.EncodeJSONText(red.Text(cp.Table))
		cp.Operation = redact.EncodeJSONText(red.Text(cp.Operation))
		f.TargetObject = &cp
	}
}

// applyGroupCoverageGaps che lọc toàn bộ giới hạn phủ của plugin trước khi gắn vào báo cáo.
func applyGroupCoverageGaps(gaps []report.CoverageGap, red *redact.Redactor, rep *report.EvidenceReport) {
	for _, g := range gaps {
		g.Category = redact.EncodeJSONText(red.Text(g.Category))
		g.RuleID = redact.EncodeJSONText(red.Text(g.RuleID))
		g.Construct = redact.EncodeJSONText(red.Text(g.Construct))
		g.Detail = redact.EncodeJSONText(red.Text(g.Detail))
		g.Location.File = redact.EncodeJSONText(red.Text(g.Location.File))
		rep.CoverageGaps = append(rep.CoverageGaps, g)
	}
}

// resolveDiffScope phân giải danh sách tệp thay đổi theo PR; thất bại chuyển về INCOMPLETE (mã 3) theo D6.
func resolveDiffScope(workDir string, opts Options, cfg config.Config, baseRef, policyBaseSHA string) (map[string]bool, []gitdiff.FileChange, string, []int, []string) {
	codes := make([]int, 0, len(opts.Groups)+1)
	incompleteReasons := make([]string, 0)
	if opts.DisableDiff || !cfg.DiffScope.Enabled || baseRef == "" {
		return nil, nil, policyBaseSHA, codes, incompleteReasons
	}
	diffRes, err := gitdiff.ChangedFiles(workDir, baseRef)
	if err != nil {
		codes = append(codes, exitcode.Incomplete)
		incompleteReasons = append(incompleteReasons, fmt.Sprintf("diff-scope unavailable: %v", err))
		return nil, nil, "", codes, incompleteReasons
	}
	effectiveBase := diffRes.MergeBase
	if effectiveBase == "" {
		effectiveBase = baseRef
	}
	return diffRes.Files, diffRes.Changes, effectiveBase, codes, incompleteReasons
}

// applyGroupFindings áp chế độ cưỡng chế, xóa cờ miễn trừ từ plugin, kiểm miễn trừ hợp lệ và che lọc D8.
func applyGroupFindings(groupName string, findings []report.Finding, rctx groupRunContext, rep *report.EvidenceReport, codes *[]int) {
	for _, f := range findings {
		// BR-006: Lõi tự quyết định miễn trừ, xóa sạch mọi cờ miễn trừ do plugin tự gắn.
		f.Suppressed = false
		f.SuppressionState = ""
		f.SuppressionReason = ""

		cleanRel, analysis := getFileSuppressionAnalysis(rctx, f.Location.File)
		emitFileSuppressionsOnce(rctx, cleanRel, analysis, rep, codes)

		mode := ClampRuleMode(f.RuleID, rctx.cfg.EffectiveMode(f.RuleID))
		if mode == config.ModeOff {
			continue
		}
		if f.Severity == report.SeverityInfo && mode == config.ModeBlocking {
			mode = config.ModeAdvisory
		}
		f.Group = groupName
		f.Mode = string(mode)

		if dir, matched := suppression.Match(analysis.Directives, f.RuleID, f.Location.StartLine); matched {
			f.Suppressed = true
			f.SuppressionState = string(dir.State)
			f.SuppressionReason = dir.Reason
		} else if _, pending := suppression.MatchPending(analysis.Directives, f.RuleID, f.Location.StartLine); pending {
			f.Suppressed = false
			f.SuppressionState = string(suppression.StatePending)
			f.SuppressionReason = ""
		}

		redactFinding(&f, rctx.red)

		rep.Findings = append(rep.Findings, f)
		if !f.Suppressed && mode == config.ModeBlocking {
			*codes = append(*codes, exitcode.Fail)
		}
	}
}

// finalizeReport chạy chốt CanaryGate D8 (xóa trắng báo cáo nếu hỏng), gộp mã thoát 2 > 1 > 3 > 0 và chốt trạng thái.
func finalizeReport(rep *report.EvidenceReport, red *redact.Redactor, codes []int, incompleteReasons []string, canaryCheck func(*redact.Redactor, *report.EvidenceReport) bool) error {
	summary := red.Summary()
	passed := summary.CanaryPassed
	if passed && canaryCheck != nil {
		passed = canaryCheck(red, rep)
	}
	summary.CanaryPassed = passed
	rep.Redaction = summary

	if !passed {
		// BR-013 / S-003.3: fail-closed xóa trắng Findings, CoverageGaps, NewSuppressions & IncompleteReason.
		rep.Findings = make([]report.Finding, 0)
		rep.CoverageGaps = make([]report.CoverageGap, 0)
		rep.NewSuppressions = make([]report.NewSuppression, 0)
		rep.IncompleteReason = ""
		rep.Status = report.StatusIncomplete
		rep.ExitCode = exitcode.ToolError
		return ErrRedactionCanaryFailed
	}

	if len(incompleteReasons) > 0 {
		rep.IncompleteReason = redact.EncodeJSONText(red.Text(strings.Join(incompleteReasons, "; ")))
	}
	rep.ExitCode = exitcode.Merge(codes...)
	switch rep.ExitCode {
	case exitcode.Pass:
		rep.Status = report.StatusPass
	case exitcode.Fail:
		rep.Status = report.StatusFail
	default:
		rep.Status = report.StatusIncomplete
	}
	return nil
}

func newRunID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "run_" + hex.EncodeToString(b[:])
}
