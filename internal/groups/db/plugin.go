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

// Run điều phối mỏng luồng kiểm tra đồ thị migration, bất biến lịch sử và cú pháp SQL mục tiêu.
func (p *Plugin) Run(ctx context.Context, req engine.RunRequest) engine.GroupResult {
	if ctx != nil && ctx.Err() != nil {
		return engine.GroupResult{
			Group:            p.Name(),
			Incomplete:       true,
			IncompleteReason: "db verification cancelled before completion",
		}
	}

	dbPolicy := req.Config.Groups.DB
	loader := infrastructure.NewFSRepoLoader(req.WorkDir, dbPolicy.OutOfBandDir)
	uc := application.NewVerifyMigrationGraph(loader)

	verifyOut := uc.Execute(ctx, application.VerifyGraphInput{
		MigrationsDir: dbPolicy.MigrationsDir,
		OutOfBandDir:  dbPolicy.OutOfBandDir,
		ORMProfile:    domain.ORMProfile(dbPolicy.ORMProfile),
		BaseRef:       req.BaseRef,
		HasDiffScope:  req.ChangedFiles != nil,
		Changes:       mapGitChangesToDomain(req.ChangedDetails),
		ChangedFiles:  sortedMapKeys(req.ChangedFiles),
	})

	mapped := presentation.MapVerifyOutput(ctx, req.WorkDir, req.Lang, verifyOut)
	driftMapped := runNetStateDrift(ctx, req.WorkDir, req.Lang, dbPolicy.OutOfBandDir, verifyOut, mapped.Incomplete)
	txRefsMapped := runTxAndRefs(ctx, req.WorkDir, req.Lang, dbPolicy, verifyOut, mapped.Incomplete, req.ChangedFiles != nil)
	lockMapped := runAuxiliaryLockLinter(ctx, req.WorkDir, req.Lang, req.Config, verifyOut, txRefsMapped.KnownPartitionedTables, mapped.Incomplete)
	if lockMapped.Err != nil {
		return engine.GroupResult{Group: p.Name(), Err: lockMapped.Err}
	}

	findings := make([]report.Finding, 0, len(mapped.Findings)+len(driftMapped.Findings)+len(txRefsMapped.Findings)+len(lockMapped.Findings))
	findings = append(findings, mapped.Findings...)
	findings = append(findings, driftMapped.Findings...)
	findings = append(findings, txRefsMapped.Findings...)
	findings = append(findings, lockMapped.Findings...)

	gaps := make([]report.CoverageGap, 0, len(driftMapped.CoverageGaps)+len(txRefsMapped.CoverageGaps)+len(lockMapped.CoverageGaps))
	gaps = append(gaps, driftMapped.CoverageGaps...)
	gaps = append(gaps, txRefsMapped.CoverageGaps...)
	gaps = append(gaps, lockMapped.CoverageGaps...)

	incomplete := mapped.Incomplete || driftMapped.Incomplete || txRefsMapped.Incomplete || lockMapped.Incomplete
	reason := mergeIncompleteReasons(
		mergeIncompleteReasons(mapped.IncompleteReason, driftMapped.IncompleteReason),
		mergeIncompleteReasons(txRefsMapped.IncompleteReason, lockMapped.IncompleteReason),
	)
	return engine.GroupResult{
		Group:            p.Name(),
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
