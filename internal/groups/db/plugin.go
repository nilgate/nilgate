// Package db là điểm lắp ráp mỏng (Composition Adapter) cho phân hệ dlatch (nilgate db).
// Kiến trúc bên trong tuân thủ nghiêm Clean Architecture 4 tầng theo feature:
//
//	internal/groups/db/
//	├── plugin.go               # Triển khai engine.GroupPlugin mỏng
//	├── shared/                 # Kiểu giá trị & cổng thuần dùng chung (>= 2 feature)
//	└── features/<tên>/         # Mỗi tính năng chia đúng 4 tầng:
//	    ├── domain/             # Nghiệp vụ thuần (0 IO, 0 exec, 0 driver)
//	    ├── application/        # Use case & định nghĩa Port
//	    ├── infrastructure/     # Hiện thực hóa Port (FS, Git, pgparse, pgx, OCI)
//	    └── presentation/       # Lắp ráp phụ thuộc & ánh xạ DTO Finding
package db

import (
	"context"
	"slices"

	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/gitdiff"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/infrastructure"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/presentation"
	"github.com/nilgate/nilgate/internal/report"
)

// Plugin kết nối phân hệ kiểm chứng CSDL (dlatch) vào Core Gate Engine.
type Plugin struct{}

var _ engine.GroupPlugin = (*Plugin)(nil)

// New khởi tạo plugin nhóm db cho Core Gate Engine.
func New() *Plugin {
	return &Plugin{}
}

// Name trả về mã định danh nhóm kiểm chứng theo hợp đồng m1-kernel-db-v0.
func (p *Plugin) Name() string {
	return "db"
}

// Run điều phối mỏng luồng kiểm tra đồ thị migration, bất biến lịch sử, drift, tx-refs, lock và RLS.
func (p *Plugin) Run(ctx context.Context, req engine.RunRequest) engine.GroupResult {
	if ctx != nil && ctx.Err() != nil {
		reason := "db verification cancelled before completion"
		if req.Lang == "vi" {
			reason = "Quá trình kiểm chứng nhóm db đã bị hủy trước khi hoàn tất"
		}
		return engine.GroupResult{
			Group:            p.Name(),
			Incomplete:       true,
			IncompleteReason: reason,
		}
	}

	dbPolicy := req.Config.Groups.DB
	loader := infrastructure.NewFSRepoLoader(req.WorkDir, dbPolicy.OutOfBandDir)
	uc := application.NewVerifyMigrationGraph(loader)

	hasDiff := req.ChangedFiles != nil
	verifyOut := uc.Execute(ctx, application.VerifyGraphInput{
		MigrationsDir: dbPolicy.MigrationsDir,
		OutOfBandDir:  dbPolicy.OutOfBandDir,
		ORMProfile:    domain.ORMProfile(dbPolicy.ORMProfile),
		BaseRef:       req.BaseRef,
		HasDiffScope:  hasDiff,
		Changes:       mapGitChangesToDomain(req.ChangedDetails),
		ChangedFiles:  sortedMapKeys(req.ChangedFiles),
	})

	mapped := presentation.MapVerifyOutput(ctx, req.WorkDir, req.Lang, verifyOut)
	driftMapped := runNetStateDrift(ctx, req.WorkDir, req.Lang, dbPolicy.OutOfBandDir, verifyOut, mapped.Incomplete)
	txRefsMapped := runTxAndRefs(ctx, req.WorkDir, req.Lang, dbPolicy, verifyOut, mapped.Incomplete, hasDiff)
	lockMapped := runAuxiliaryLockLinter(ctx, req.WorkDir, req.Lang, req.Config, verifyOut, txRefsMapped.KnownPartitionedTables, mapped.Incomplete)
	if lockMapped.Err != nil {
		return engine.GroupResult{Group: p.Name(), Err: lockMapped.Err}
	}
	rlsMapped := runRLSGuard(ctx, req.WorkDir, req.Lang, dbPolicy, req.BaseRef, verifyOut, mapped.Incomplete, hasDiff)

	return assembleDBGroupResult(p.Name(),
		groupPart{mapped.Findings, nil, mapped.Incomplete, mapped.IncompleteReason},
		groupPart{driftMapped.Findings, driftMapped.CoverageGaps, driftMapped.Incomplete, driftMapped.IncompleteReason},
		groupPart{txRefsMapped.Findings, txRefsMapped.CoverageGaps, txRefsMapped.Incomplete, txRefsMapped.IncompleteReason},
		groupPart{lockMapped.Findings, lockMapped.CoverageGaps, lockMapped.Incomplete, lockMapped.IncompleteReason},
		groupPart{rlsMapped.Findings, nil, rlsMapped.Incomplete, rlsMapped.IncompleteReason},
	)
}

type groupPart struct {
	findings         []report.Finding
	gaps             []report.CoverageGap
	incomplete       bool
	incompleteReason string
}

func assembleDBGroupResult(group string, parts ...groupPart) engine.GroupResult {
	var findings []report.Finding
	var gaps []report.CoverageGap
	incomplete := false
	reason := ""
	for _, pt := range parts {
		findings = append(findings, pt.findings...)
		gaps = append(gaps, pt.gaps...)
		incomplete = incomplete || pt.incomplete
		reason = mergeIncompleteReasons(reason, pt.incompleteReason)
	}
	return engine.GroupResult{
		Group:            group,
		Findings:         findings,
		CoverageGaps:     gaps,
		Incomplete:       incomplete,
		IncompleteReason: reason,
	}
}

func mergeIncompleteReasons(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	default:
		return a + "; " + b
	}
}

func mapGitChangesToDomain(changes []gitdiff.FileChange) []domain.HistoryFileChange {
	if len(changes) == 0 {
		return nil
	}
	out := make([]domain.HistoryFileChange, 0, len(changes))
	for _, ch := range changes {
		out = append(out, domain.HistoryFileChange{
			Op:      domain.HistoryChangeOp(ch.Status),
			Path:    ch.Path,
			OldPath: ch.OldPath,
		})
	}
	return out
}

func sortedMapKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
