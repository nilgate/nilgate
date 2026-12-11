// Package infrastructure hiện thực adapter đọc đồ thị migration từ hệ tệp làm việc và cây Git baseline.
package infrastructure

import (
	"context"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

// FSRepoLoader triển khai application.MigrationRepoPort đọc siêu dữ liệu Drizzle từ đĩa và cây Git.
type FSRepoLoader struct {
	workDir      string
	outOfBandDir string
}

// NewFSRepoLoader khởi tạo adapter đọc migration gắn với thư mục kho workDir và outOfBandDir.
func NewFSRepoLoader(workDir, outOfBandDir string) *FSRepoLoader {
	return &FSRepoLoader{workDir: workDir, outOfBandDir: outOfBandDir}
}

// LoadCurrent tải đồ thị migration hiện tại trực tiếp trên working tree (chặn symlink & path traversal).
func (l *FSRepoLoader) LoadCurrent(
	ctx context.Context,
	migrationsDir string,
	_ domain.ORMProfile,
) (application.SnapshotLoadResult, error) {
	reader, err := newFSTreeReader(l.workDir)
	if err != nil {
		return application.SnapshotLoadResult{}, err
	}
	res, loadErr := l.loadFromTree(ctx, reader, migrationsDir, false)
	closeErr := reader.Close()
	if loadErr != nil {
		return application.SnapshotLoadResult{}, loadErr
	}
	if closeErr != nil {
		return application.SnapshotLoadResult{}, closeErr
	}
	return res, nil
}

// LoadBaseline tải đồ thị migration baseline tại baseRef trực tiếp từ cây Git chuẩn.
func (l *FSRepoLoader) LoadBaseline(
	ctx context.Context,
	baseRef, migrationsDir string,
	_ domain.ORMProfile,
) (application.SnapshotLoadResult, error) {
	reader, err := newGitTreeReader(l.workDir, baseRef)
	if err != nil {
		return application.SnapshotLoadResult{}, err
	}
	res, loadErr := l.loadFromTree(ctx, reader, migrationsDir, true)
	closeErr := reader.Close()
	if loadErr != nil {
		return application.SnapshotLoadResult{}, loadErr
	}
	if closeErr != nil {
		return application.SnapshotLoadResult{}, closeErr
	}
	return res, nil
}

// ListOutOfBandSQL liệt kê toàn bộ tệp .sql hợp lệ trong outOfBandDir trên working tree.
func (l *FSRepoLoader) ListOutOfBandSQL(ctx context.Context, outOfBandDir string) ([]string, error) {
	cleanOOB, err := validateCleanRepoDir(outOfBandDir)
	if err != nil {
		return nil, err
	}
	reader, err := newFSTreeReader(l.workDir)
	if err != nil {
		return nil, err
	}
	exists, files, listErr := reader.ListDirFiles(ctx, cleanOOB)
	closeErr := reader.Close()
	if listErr != nil {
		return nil, listErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if !exists {
		return []string{}, nil
	}
	return filterSQLPaths(files), nil
}

func (l *FSRepoLoader) loadFromTree(
	ctx context.Context,
	reader treeReader,
	migrationsDir string,
	includeBaselineOOB bool,
) (application.SnapshotLoadResult, error) {
	cleanMig, err := validateCleanRepoDir(migrationsDir)
	if err != nil {
		return application.SnapshotLoadResult{}, err
	}
	cleanOOB := ""
	if strings.TrimSpace(l.outOfBandDir) != "" {
		cleanOOB, err = validateCleanRepoDir(l.outOfBandDir)
		if err != nil {
			return application.SnapshotLoadResult{}, err
		}
	}

	var trackedOOB []string
	if includeBaselineOOB && cleanOOB != "" {
		existsOOB, oobFiles, err := reader.ListDirFiles(ctx, cleanOOB)
		if err != nil {
			return application.SnapshotLoadResult{}, err
		}
		if existsOOB {
			trackedOOB = filterSQLPaths(oobFiles)
		}
	}

	exists, rawFiles, err := reader.ListDirFiles(ctx, cleanMig)
	if err != nil {
		return application.SnapshotLoadResult{}, err
	}
	if !exists {
		return application.SnapshotLoadResult{
			Exists:       false,
			TrackedFiles: trackedOOB,
		}, nil
	}

	migFiles := excludeSubdirFiles(rawFiles, cleanOOB)
	fileSet := make(map[string]bool, len(migFiles))
	for _, f := range migFiles {
		fileSet[f] = true
	}

	journalPath := cleanMig + "/meta/_journal.json"
	var res application.SnapshotLoadResult
	if fileSet[journalPath] {
		res, err = loadJournalV0(ctx, reader, cleanMig, journalPath, migFiles, fileSet)
	} else {
		res, err = loadWithoutJournal(ctx, reader, cleanMig, migFiles)
	}
	if err != nil {
		return application.SnapshotLoadResult{}, err
	}
	res.TrackedFiles = append(res.TrackedFiles, trackedOOB...)
	return res, nil
}

func excludeSubdirFiles(files []string, excludedDir string) []string {
	if excludedDir == "" {
		return files
	}
	prefix := excludedDir + "/"
	out := make([]string, 0, len(files))
	for _, f := range files {
		if f == excludedDir || strings.HasPrefix(f, prefix) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func filterSQLPaths(files []string) []string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		if strings.HasSuffix(strings.ToLower(f), ".sql") {
			out = append(out, f)
		}
	}
	return out
}

func isInvalidTag(tag string) bool {
	return strings.ContainsAny(tag, "/\\\x00") || strings.Contains(tag, "..")
}

// _ đảm bảo FSRepoLoader luôn tuân thủ chặt giao diện application.MigrationRepoPort tại thời điểm biên dịch.
var _ application.MigrationRepoPort = (*FSRepoLoader)(nil)
