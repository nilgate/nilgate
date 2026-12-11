package engine

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/nilgate/nilgate/internal/config"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/redact"
	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/suppression"
	"github.com/nilgate/nilgate/internal/version"
)

// RunRequest mang ngữ cảnh thực thi đã phân giải từ Lõi xuống từng GroupPlugin.
type RunRequest struct {
	WorkDir      string
	Config       config.Config
	ChangedFiles map[string]bool // nil khi tắt phạm vi diff
	Redactor     *redact.Redactor
	Now          time.Time
}

// GroupResult là kết quả trả về từ một nhóm kiểm chứng nội tiến trình (db, web, trust, ops, ai).
type GroupResult struct {
	Group            string
	Findings         []report.Finding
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
	plugins map[string]GroupPlugin
	nowFunc func() time.Time
}

// New khởi tạo Gate Engine với danh sách plugin rỗng.
func New() *Engine {
	return &Engine{
		plugins: make(map[string]GroupPlugin),
		nowFunc: func() time.Time { return time.Now().UTC() },
	}
}

// Register đăng ký một plugin nhóm kiểm chứng vào Lõi.
func (e *Engine) Register(p GroupPlugin) {
	e.plugins[p.Name()] = p
}

// Options cấu hình tham số cho một phiên thực thi của Lõi.
type Options struct {
	WorkDir        string
	ConfigPath     string
	TrustedBaseRef string // khi có mặt, khóa chính sách cưỡng chế từ tham chiếu Git chuẩn (chống giả mạo PR)
	DiffBaseRef    string // ghi đè config.DiffScope.BaseRef khi được truyền
	DisableDiff    bool
	Groups         []string
}

// Execute chạy các nhóm kiểm chứng được yêu cầu và sinh báo cáo EvidenceReport.v0 đã che lọc.
func (e *Engine) Execute(ctx context.Context, opts Options) (*report.EvidenceReport, error) {
	now := e.nowFunc()
	workDir, err := resolveWorkDir(opts.WorkDir)
	if err != nil {
		return nil, err
	}
	loaded, err := config.Load(workDir, opts.ConfigPath, opts.TrustedBaseRef)
	if err != nil {
		return nil, err
	}

	baseRef := opts.DiffBaseRef
	if baseRef == "" {
		baseRef = loaded.Config.DiffScope.BaseRef
	}

	rep := newEvidenceReport(now, loaded, baseRef, opts.Groups)
	red := redact.New()
	appendTamperFinding(rep, loaded.TamperFinding, red)

	changedFiles, codes, incompleteReasons := resolveDiffScope(workDir, opts, loaded.Config, baseRef)
	e.runGroups(ctx, groupRunContext{
		workDir:      workDir,
		groups:       opts.Groups,
		cfg:          loaded.Config,
		changedFiles: changedFiles,
		red:          red,
		now:          now,
		supCache:     make(map[string][]suppression.Directive),
	}, rep, &codes, &incompleteReasons)

	finalizeReport(rep, red, codes, incompleteReasons)
	return rep, nil
}

type groupRunContext struct {
	workDir      string
	groups       []string
	cfg          config.Config
	changedFiles map[string]bool
	red          *redact.Redactor
	now          time.Time
	supCache     map[string][]suppression.Directive
}

func (e *Engine) runGroups(ctx context.Context, rctx groupRunContext, rep *report.EvidenceReport, codes *[]int, incompleteReasons *[]string) {
	for _, groupName := range rctx.groups {
		plugin, ok := e.plugins[groupName]
		if !ok {
			*codes = append(*codes, exitcode.Incomplete)
			*incompleteReasons = append(*incompleteReasons, fmt.Sprintf("group %q is not yet implemented in %s", groupName, version.Version))
			continue
		}
		gr := plugin.Run(ctx, RunRequest{
			WorkDir:      rctx.workDir,
			Config:       rctx.cfg,
			ChangedFiles: rctx.changedFiles,
			Redactor:     rctx.red,
			Now:          rctx.now,
		})
		if gr.Err != nil {
			*codes = append(*codes, exitcode.ToolError)
			*incompleteReasons = append(*incompleteReasons, fmt.Sprintf("%s error: %v", groupName, gr.Err))
			continue
		}
		if gr.Incomplete {
			*codes = append(*codes, exitcode.Incomplete)
			reason := gr.IncompleteReason
			if reason == "" {
				reason = fmt.Sprintf("group %q returned INCOMPLETE", groupName)
			}
			*incompleteReasons = append(*incompleteReasons, reason)
		}
		applyGroupFindings(groupName, gr.Findings, rctx, rep, codes)
	}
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
