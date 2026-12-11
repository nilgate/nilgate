package engine

import (
	"context"
	"fmt"
	"os"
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

// RunRequest mang ngữ cảnh thực thi đã phân giải từ Lõi xuống từng GroupPlugin.
type RunRequest struct {
	WorkDir        string
	Config         config.Config
	BaseRef        string
	ChangedFiles   map[string]bool      // nil khi tắt phạm vi diff
	ChangedDetails []gitdiff.FileChange // đầy đủ sự kiện A/C/M/R/D/T khi bật phạm vi diff
	Redactor       *redact.Redactor
	Now            time.Time
	Lang           string
}

// GroupResult là kết quả trả về từ một nhóm kiểm chứng nội tiến trình (db, web, trust, ops, ai).
type GroupResult struct {
	Group            string
	Findings         []report.Finding
	CoverageGaps     []report.CoverageGap
	Incomplete       bool
	IncompleteReason string
	Err              error
}

// GroupPlugin là cổng mở rộng nội tiến trình cho các nhóm kiểm chứng.
type GroupPlugin interface {
	Name() string
	Run(ctx context.Context, req RunRequest) GroupResult
}

// Engine điều phối cấu hình, phạm vi diff, plugin kiểm chứng, miễn trừ nội tuyến, che lọc D8 và mã thoát D6.
type Engine struct {
	plugins         map[string]GroupPlugin
	nowFunc         func() time.Time
	canaryCheckFunc func(*redact.Redactor, *report.EvidenceReport) bool
}

// New khởi tạo Gate Engine với danh sách plugin rỗng và chốt CanaryGate mặc định.
func New() *Engine {
	return &Engine{
		plugins:         make(map[string]GroupPlugin),
		nowFunc:         func() time.Time { return time.Now().UTC() },
		canaryCheckFunc: defaultCanaryCheck,
	}
}

// SetCanaryCheck cho phép thay thế hàm kiểm tra CanaryGate (chủ yếu phục vụ kiểm thử fail-closed).
func (e *Engine) SetCanaryCheck(fn func(*redact.Redactor, *report.EvidenceReport) bool) {
	if fn == nil {
		e.canaryCheckFunc = defaultCanaryCheck
		return
	}
	e.canaryCheckFunc = fn
}

// Register đăng ký một plugin nhóm kiểm chứng vào Lõi.
func (e *Engine) Register(p GroupPlugin) {
	e.plugins[p.Name()] = p
}

// Options cấu hình tham số cho một phiên thực thi của Lõi.
type Options struct {
	WorkDir          string
	ConfigPath       string
	TrustedBaseRef   string // khi có mặt, khóa chính sách cưỡng chế từ tham chiếu Git chuẩn (chống giả mạo PR)
	DiffBaseRef      string // ghi đè config.DiffScope.BaseRef khi được truyền
	DisableDiff      bool
	Groups           []string
	EvalTimeOverride string                     // ghi đè mốc thời gian đánh giá RFC3339 (bị cấm khi dùng TrustedBaseRef)
	Lang             string                     // ngôn ngữ hiển thị ("en" | "vi"); rỗng sẽ dùng lang của cấu hình
	RegisteredRules  map[string]bool            // danh mục mã quy tắc đã đăng ký để kiểm miễn trừ (nil nếu không giới hạn)
	CommentScanner   suppression.CommentScanner // bộ quét chú thích SQL tùy biến (nil sẽ dùng ScanSQLComments mặc định)
}

// Execute chạy các nhóm kiểm chứng được yêu cầu và sinh báo cáo EvidenceReport.v0 đã che lọc.
func (e *Engine) Execute(ctx context.Context, opts Options) (*report.EvidenceReport, error) {
	now, err := e.resolveEvaluationTime(opts.TrustedBaseRef, opts.EvalTimeOverride)
	if err != nil {
		return nil, err
	}
	workDir, err := resolveWorkDir(opts.WorkDir)
	if err != nil {
		return nil, err
	}
	loaded, err := config.Load(workDir, opts.ConfigPath, opts.TrustedBaseRef)
	if err != nil {
		return nil, err
	}
	effectiveLang, err := resolveEffectiveLang(opts.Lang, loaded.Config.Lang)
	if err != nil {
		return nil, err
	}

	baseRef := opts.DiffBaseRef
	if baseRef == "" {
		baseRef = loaded.Config.DiffScope.BaseRef
	}

	rep := newEvidenceReport(now, loaded, baseRef, opts.Groups, effectiveLang)
	red := redact.New()
	appendTamperFinding(rep, loaded.TamperFinding, loaded.Config, effectiveLang, red)

	changedFiles, changedDetails, effectiveBaseRef, codes, incompleteReasons := resolveDiffScope(workDir, opts, loaded.Config, baseRef, loaded.BaseCommitSHA)
	e.runGroups(ctx, groupRunContext{
		workDir:           workDir,
		groups:            opts.Groups,
		cfg:               loaded.Config,
		baseRef:           effectiveBaseRef,
		baseCommitSHA:     loaded.BaseCommitSHA,
		registeredRules:   opts.RegisteredRules,
		commentScanner:    opts.CommentScanner,
		changedFiles:      changedFiles,
		changedDetails:    changedDetails,
		red:               red,
		now:               now,
		lang:              effectiveLang,
		supCache:          make(map[string]suppression.AnalyzeResult),
		supInvalidEmitted: make(map[string]bool),
	}, rep, &codes, &incompleteReasons)

	if err := finalizeReport(rep, red, codes, incompleteReasons, e.canaryCheckFunc); err != nil {
		return rep, err
	}
	return rep, nil
}

type groupRunContext struct {
	workDir           string
	groups            []string
	cfg               config.Config
	baseRef           string
	baseCommitSHA     string
	registeredRules   map[string]bool
	commentScanner    suppression.CommentScanner
	changedFiles      map[string]bool
	changedDetails    []gitdiff.FileChange
	red               *redact.Redactor
	now               time.Time
	lang              string
	supCache          map[string]suppression.AnalyzeResult
	supInvalidEmitted map[string]bool
}

func (e *Engine) runGroups(ctx context.Context, rctx groupRunContext, rep *report.EvidenceReport, codes *[]int, incompleteReasons *[]string) {
	ranRegisteredPlugin := false
	for _, groupName := range rctx.groups {
		plugin, ok := e.plugins[groupName]
		if !ok {
			*codes = append(*codes, exitcode.Incomplete)
			*incompleteReasons = append(*incompleteReasons, fmt.Sprintf("group %q is not yet implemented in %s", groupName, version.Version))
			continue
		}
		gr := plugin.Run(ctx, RunRequest{
			WorkDir:        rctx.workDir,
			Config:         rctx.cfg,
			BaseRef:        rctx.baseRef,
			ChangedFiles:   rctx.changedFiles,
			ChangedDetails: rctx.changedDetails,
			Redactor:       rctx.red,
			Now:            rctx.now,
			Lang:           rctx.lang,
		})
		if gr.Err != nil {
			*codes = append(*codes, exitcode.ToolError)
			*incompleteReasons = append(*incompleteReasons, fmt.Sprintf("%s error: %v", groupName, gr.Err))
			continue
		}
		ranRegisteredPlugin = true
		if gr.Incomplete {
			*codes = append(*codes, exitcode.Incomplete)
			reason := gr.IncompleteReason
			if reason == "" {
				reason = fmt.Sprintf("group %q returned INCOMPLETE", groupName)
			}
			*incompleteReasons = append(*incompleteReasons, reason)
		}
		applyGroupFindings(groupName, gr.Findings, rctx, rep, codes)
		applyGroupCoverageGaps(gr.CoverageGaps, rctx.red, rep)
	}
	if ranRegisteredPlugin {
		scanInScopeSQLSuppressions(rctx, rep, codes)
	}
}

func (e *Engine) resolveEvaluationTime(trustedBaseRef, override string) (time.Time, error) {
	if override == "" {
		return e.nowFunc(), nil
	}
	if trustedBaseRef != "" {
		return time.Time{}, fmt.Errorf("%s: Evaluation clock override is forbidden when running with a locked policy base", config.ErrCodeClockOverrideForbidden)
	}
	parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(override))
	if err != nil {
		return time.Time{}, fmt.Errorf("%s: invalid evaluation time override (expected RFC3339)", config.ErrConfigSchemaInvalid)
	}
	return parsed.UTC(), nil
}

func resolveWorkDir(workDir string) (string, error) {
	if workDir != "" {
		return workDir, nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	return cwd, nil
}
