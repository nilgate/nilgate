package engine

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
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
		SchemaVersion: report.SchemaVersion,
		RunID:         newRunID(),
		ToolVersion:   version.Version,
		GeneratedAt:   now.Format(time.RFC3339),
		PolicyDigest:  loaded.PolicyDigest,
		PolicySource:  loaded.PolicySource,
		SourceContext: report.DetectSourceContext(baseRef),
		Status:        report.StatusPass,
		ExitCode:      exitcode.Pass,
		Groups:        append([]string(nil), groups...),
		Findings:      make([]report.Finding, 0),
		Attestation:   report.Attestation{State: "unsigned"},
		EffectiveLang: lang,
	}
}

// appendTamperFinding bản địa hóa và đưa phát hiện giả mạo NG-CORE-POL-001 qua bộ che lọc trước khi gắn vào báo cáo.
func appendTamperFinding(rep *report.EvidenceReport, finding *report.Finding, lang string, red *redact.Redactor) {
	if finding == nil {
		return
	}
	tf := *finding
	config.LocalizePolicyTamperFinding(&tf, lang)
	tf.Message = red.Text(tf.Message)
	tf.SafeFixHint = red.Text(tf.SafeFixHint)
	tf.Location.File = red.Text(tf.Location.File)
	rep.Findings = append(rep.Findings, tf)
}

// resolveDiffScope phân giải danh sách tệp thay đổi theo PR; thất bại chuyển về INCOMPLETE (mã 3) theo D6.
func resolveDiffScope(workDir string, opts Options, cfg config.Config, baseRef string) (map[string]bool, []int, []string) {
	codes := make([]int, 0, len(opts.Groups)+1)
	incompleteReasons := make([]string, 0)
	if opts.DisableDiff || !cfg.DiffScope.Enabled || baseRef == "" {
		return nil, codes, incompleteReasons
	}
	diffRes, err := gitdiff.ChangedFiles(workDir, baseRef)
	if err != nil {
		codes = append(codes, exitcode.Incomplete)
		incompleteReasons = append(incompleteReasons, fmt.Sprintf("diff-scope unavailable: %v", err))
		return nil, codes, incompleteReasons
	}
	return diffRes.Files, codes, incompleteReasons
}

// applyGroupFindings áp chế độ cưỡng chế, miễn trừ nội tuyến và che lọc D8 bắt buộc cho từng phát hiện.
func applyGroupFindings(groupName string, findings []report.Finding, rctx groupRunContext, rep *report.EvidenceReport, codes *[]int) {
	for _, f := range findings {
		mode := rctx.cfg.EffectiveMode(f.RuleID)
		if mode == config.ModeOff {
			continue
		}
		f.Group = groupName
		f.Mode = string(mode)

		if dir, matched := suppression.Match(getFileSuppressions(rctx, f.Location.File), f.RuleID, f.Location.StartLine); matched {
			f.Suppressed = true
			f.SuppressionReason = dir.Reason
		}

		f.Message = rctx.red.Text(f.Message)
		f.SafeFixHint = rctx.red.Text(f.SafeFixHint)
		f.ImpactEstimate = rctx.red.Text(f.ImpactEstimate)
		f.SuppressionReason = rctx.red.Text(f.SuppressionReason)
		f.Location.File = rctx.red.Text(f.Location.File)

		rep.Findings = append(rep.Findings, f)
		if !f.Suppressed && mode == config.ModeBlocking {
			*codes = append(*codes, exitcode.Fail)
		}
	}
}

func getFileSuppressions(rctx groupRunContext, relFile string) []suppression.Directive {
	if relFile == "" {
		return nil
	}
	if dirs, ok := rctx.supCache[relFile]; ok {
		return dirs
	}
	full := relFile
	if !filepath.IsAbs(full) {
		full = filepath.Join(rctx.workDir, relFile)
	}
	b, err := os.ReadFile(full)
	if err != nil {
		rctx.supCache[relFile] = nil
		return nil
	}
	dirs := suppression.Parse(string(b), rctx.now)
	rctx.supCache[relFile] = dirs
	return dirs
}

// finalizeReport chạy tự kiểm canary D8, gộp mã thoát theo thứ tự ưu tiên 2 > 1 > 3 > 0 và chốt trạng thái.
func finalizeReport(rep *report.EvidenceReport, red *redact.Redactor, codes []int, incompleteReasons []string) {
	rep.Redaction = red.Summary()
	if !rep.Redaction.CanaryPassed {
		codes = append(codes, exitcode.ToolError)
		incompleteReasons = append(incompleteReasons, "D8 redaction canary self-test failed (fail-closed)")
	}
	if len(incompleteReasons) > 0 {
		rep.IncompleteReason = red.Text(strings.Join(incompleteReasons, "; "))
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
}

func newRunID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "run_" + hex.EncodeToString(b[:])
}
