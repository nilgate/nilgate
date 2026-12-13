package infrastructure

import (
	"context"
	"os"
	"strings"

	"github.com/nilgate/nilgate/internal/config"
	"github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/domain"
)

// FSRlsGuardAdapter triển khai application.RLSGuardPort sử dụng cây FS (os.OpenRoot), Git BaseRef và pgparse WASM.
type FSRlsGuardAdapter struct {
	workDir string
}

var _ application.RLSGuardPort = (*FSRlsGuardAdapter)(nil)

// NewFSRlsGuardAdapter khởi tạo adapter hạ tầng rls-guard gắn với thư mục làm việc của kho mã nguồn.
func NewFSRlsGuardAdapter(workDir string) *FSRlsGuardAdapter {
	return &FSRlsGuardAdapter{workDir: workDir}
}

// DetectActivation đánh giá kích hoạt hồ sơ RLS (auto|on|off) từ cấu hình, supabase/config.toml hoặc AST lịch sử.
func (a *FSRlsGuardAdapter) DetectActivation(ctx context.Context, in application.DetectActivationInput) (application.RLSActivation, error) {
	res, err := DetectRLSActivation(ctx, DetectRequest{
		Mode:             in.Mode,
		WorkDir:          a.workDir,
		BaseRef:          in.BaseRef,
		BaselineSQLPaths: in.BaselineSQLPaths,
		HistorySQLPaths:  in.HistorySQLPaths,
	})
	if err != nil {
		return application.RLSActivation{}, err
	}
	return application.RLSActivation{
		Enabled: res.Enabled,
		Reason:  res.Reason,
	}, nil
}

// ExtractBaselineEvents đọc trực tiếp từng tệp SQL lịch sử trên cây Git BaseRef và trích danh sách sự kiện RLS.
func (a *FSRlsGuardAdapter) ExtractBaselineEvents(ctx context.Context, baseRef string, paths []string) ([]domain.RLSEvent, error) {
	if len(paths) == 0 || strings.TrimSpace(baseRef) == "" {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	baseSHA, err := config.ResolveCommitSHA(a.workDir, baseRef)
	if err != nil {
		return nil, err
	}
	blobs, err := loadGitRegularBlobsBatch(ctx, a.workDir, baseSHA, paths)
	if err != nil {
		return nil, err
	}
	var all []domain.RLSEvent
	for _, b := range blobs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		evs, err := ExtractRLSEventsFromSQL(b.relPath, string(b.raw))
		if err != nil {
			return nil, err
		}
		all = append(all, evs...)
	}
	return all, nil
}

// ExtractChangeEvents đọc từng tệp SQL trong phạm vi thay đổi từ working tree qua os.OpenRoot và trích sự kiện RLS.
func (a *FSRlsGuardAdapter) ExtractChangeEvents(ctx context.Context, paths []string) ([]domain.RLSEvent, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	root, err := os.OpenRoot(a.workDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	var all []domain.RLSEvent
	for _, relPath := range paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cleanRel, raw, err := readWorkDirSQLFile(root, relPath)
		if err != nil {
			return nil, err
		}
		evs, err := ExtractRLSEventsFromSQL(cleanRel, string(raw))
		if err != nil {
			return nil, err
		}
		all = append(all, evs...)
	}
	return all, nil
}
