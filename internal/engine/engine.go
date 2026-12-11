package engine

import (
	"context"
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

// RunRequest carries resolved execution context passed from the Kernel to each GroupPlugin.
type RunRequest struct {
	WorkDir      string
	Config       config.Config
	ChangedFiles map[string]bool // nil when diff-scope is disabled
	Redactor     *redact.Redactor
	Now          time.Time
}

// GroupResult is returned by an in-process verification group (e.g. db, web, trust, ops, ai).
type GroupResult struct {
	Group            string
	Findings         []report.Finding
	Incomplete       bool
	IncompleteReason string
	Err              error
}

// GroupPlugin is the in-process extension seam for M1–M2 (before OCI PluginProtocol in M3 per D18).
type GroupPlugin interface {
	Name() string
	Run(ctx context.Context, req RunRequest) GroupResult
}

// Engine is the Core Kernel Gate Engine (#89) coordinating config, diff-scope,
// plugin execution, inline suppressions, mandatory D8 redaction, and D6 exit codes.
type Engine struct {
	plugins map[string]GroupPlugin
	nowFunc func() time.Time
}

// New constructs a Gate Engine with an empty plugin registry.
func New() *Engine {
	return &Engine{
		plugins: make(map[string]GroupPlugin),
		nowFunc: func() time.Time { return time.Now().UTC() },
	}
}

// Register adds a verification group plugin to the Kernel.
func (e *Engine) Register(p GroupPlugin) {
	e.plugins[p.Name()] = p
}

// Options configures a single Kernel execution.
type Options struct {
	WorkDir        string
	ConfigPath     string
	TrustedBaseRef string // when set, locks blocking policy from this git ref (anti-PR tamper)
	DiffBaseRef    string // overrides config.DiffScope.BaseRef when set
	DisableDiff    bool
	Groups         []string
}

// Execute runs the requested verification groups and produces a redacted EvidenceReport.v0.
func (e *Engine) Execute(ctx context.Context, opts Options) (*report.EvidenceReport, error) {
	now := e.nowFunc()
	workDir := opts.WorkDir
	if workDir == "" {
		var err error
		workDir, err = os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("resolve working directory: %w", err)
		}
	}

	loaded, err := config.Load(workDir, opts.ConfigPath, opts.TrustedBaseRef)
	if err != nil {
		return nil, err
	}

	baseRef := opts.DiffBaseRef
	if baseRef == "" {
		baseRef = loaded.Config.DiffScope.BaseRef
	}

	rep := &report.EvidenceReport{
		SchemaVersion: report.SchemaVersion,
		RunID:         newRunID(),
		ToolVersion:   version.Version,
		GeneratedAt:   now.Format(time.RFC3339),
		PolicyDigest:  loaded.PolicyDigest,
		PolicySource:  loaded.PolicySource,
		SourceContext: report.DetectSourceContext(baseRef),
		Status:        report.StatusPass,
		ExitCode:      exitcode.Pass,
		Groups:        append([]string(nil), opts.Groups...),
		Findings:      make([]report.Finding, 0),
		Attestation:   report.Attestation{State: "unsigned"},
	}

	red := redact.New()
	codes := make([]int, 0, len(opts.Groups)+1)
	incompleteReasons := make([]string, 0)

	// Optional PR diff-scoped resolution (--base).
	var changedFiles map[string]bool
	if !opts.DisableDiff && loaded.Config.DiffScope.Enabled && baseRef != "" {
		diffRes, err := gitdiff.ChangedFiles(workDir, baseRef)
		if err != nil {
			// Fail-closed per D6: unable to resolve diff-base -> INCOMPLETE (3), never PASS.
			codes = append(codes, exitcode.Incomplete)
			incompleteReasons = append(incompleteReasons, fmt.Sprintf("diff-scope unavailable: %v", err))
		} else {
			changedFiles = diffRes.Files
		}
	}

	// Cache inline suppressions per file so each file is parsed at most once.
	supCache := make(map[string][]suppression.Directive)
	getSuppressions := func(relFile string) []suppression.Directive {
		if relFile == "" {
			return nil
		}
		if dirs, ok := supCache[relFile]; ok {
			return dirs
		}
		full := relFile
		if !filepath.IsAbs(full) {
			full = filepath.Join(workDir, relFile)
		}
		b, err := os.ReadFile(full)
		if err != nil {
			supCache[relFile] = nil
			return nil
		}
		dirs := suppression.Parse(string(b), now)
		supCache[relFile] = dirs
		return dirs
	}

	for _, groupName := range opts.Groups {
		plugin, ok := e.plugins[groupName]
		if !ok {
			codes = append(codes, exitcode.Incomplete)
			incompleteReasons = append(incompleteReasons, fmt.Sprintf("group %q is not yet implemented in %s", groupName, version.Version))
			continue
		}

		gr := plugin.Run(ctx, RunRequest{
			WorkDir:      workDir,
			Config:       loaded.Config,
			ChangedFiles: changedFiles,
			Redactor:     red,
			Now:          now,
		})

		if gr.Err != nil {
			codes = append(codes, exitcode.ToolError)
			incompleteReasons = append(incompleteReasons, fmt.Sprintf("%s error: %v", groupName, gr.Err))
			continue
		}
		if gr.Incomplete {
			codes = append(codes, exitcode.Incomplete)
			if gr.IncompleteReason != "" {
				incompleteReasons = append(incompleteReasons, gr.IncompleteReason)
			} else {
				incompleteReasons = append(incompleteReasons, fmt.Sprintf("group %q returned INCOMPLETE", groupName))
			}
		}

		for _, f := range gr.Findings {
			mode := loaded.Config.EffectiveMode(f.RuleID)
			if mode == config.ModeOff {
				continue
			}
			f.Group = groupName
			f.Mode = string(mode)

			// Apply inline nilgate-ignore suppression if valid.
			if dir, matched := suppression.Match(getSuppressions(f.Location.File), f.RuleID, f.Location.StartLine); matched {
				f.Suppressed = true
				f.SuppressionReason = dir.Reason
			}

			// Mandatory D8 redaction across every string field in every finding.
			f.Message = red.Text(f.Message)
			f.SafeFixHint = red.Text(f.SafeFixHint)
			f.ImpactEstimate = red.Text(f.ImpactEstimate)
			f.SuppressionReason = red.Text(f.SuppressionReason)
			f.Location.File = red.Text(f.Location.File)

			rep.Findings = append(rep.Findings, f)

			if !f.Suppressed && mode == config.ModeBlocking {
				codes = append(codes, exitcode.Fail)
			}
		}
	}

	// Mandatory D8 canary self-check before emitting report (fail-closed if canary fails).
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

	return rep, nil
}

func newRunID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "run_" + hex.EncodeToString(b[:])
}
