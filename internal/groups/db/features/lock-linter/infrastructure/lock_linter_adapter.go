package infrastructure

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/application"
)

const maxLockLintSQLBytes int64 = 16 << 20

// FSLockLinterAdapter triển khai application.LockLinterPort đọc SQL chống symlink và gọi Squawk cô lập.
type FSLockLinterAdapter struct {
	workDir  string
	cacheDir string
	timeout  time.Duration
	runner   *Runner
}

var _ application.LockLinterPort = (*FSLockLinterAdapter)(nil)

// NewFSLockLinterAdapter khởi tạo adapter cho RunAuxiliaryLockLinter.
func NewFSLockLinterAdapter(workDir, cacheDir string, timeout time.Duration) *FSLockLinterAdapter {
	return &FSLockLinterAdapter{
		workDir:  workDir,
		cacheDir: cacheDir,
		timeout:  timeout,
		runner:   NewRunner(),
	}
}

// ReadSQLFile đọc tệp SQL tương đối trong workDir qua os.OpenRoot (chặn symlink/traversal và giới hạn 16 MiB).
func (a *FSLockLinterAdapter) ReadSQLFile(ctx context.Context, relPath string) ([]byte, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	cleanRel := path.Clean(strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/"))
	if cleanRel == "" || cleanRel == "." || strings.HasPrefix(cleanRel, "/") || strings.HasPrefix(cleanRel, "..") {
		return nil, fmt.Errorf("invalid relative sql path")
	}
	root, err := os.OpenRoot(a.workDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	osRel := filepath.FromSlash(cleanRel)
	info, err := root.Lstat(osRel)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || info.Size() > maxLockLintSQLBytes {
		return nil, fmt.Errorf("unsafe or oversized sql file")
	}
	f, err := root.Open(osRel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxLockLintSQLBytes+1))
	if err != nil || int64(len(data)) > maxLockLintSQLBytes {
		return nil, fmt.Errorf("failed to read sql file")
	}
	return data, nil
}

// RunSquawk chạy tiến trình phụ Squawk đã xác minh SHA-256 và giải mã JSON cắt bỏ 100% SQL thô.
func (a *FSLockLinterAdapter) RunSquawk(ctx context.Context, files []application.SanitizedSQLFile) (application.SubtoolRunResult, error) {
	inFiles := make([]SquawkInputFile, len(files))
	for i, f := range files {
		inFiles[i] = SquawkInputFile{RelPath: f.RelPath, SanitizedSQL: f.SanitizedSQL}
	}
	res, err := a.runner.Run(ctx, RunRequest{
		WorkDir:  a.workDir,
		CacheDir: a.cacheDir,
		Timeout:  a.timeout,
		Files:    inFiles,
	})
	if err != nil {
		return application.SubtoolRunResult{}, err
	}
	if res.MissingBinary || res.TimedOut {
		return application.SubtoolRunResult{MissingBinary: res.MissingBinary, TimedOut: res.TimedOut}, nil
	}
	decoded, err := DecodeSquawkJSON(res.RawJSON)
	if err != nil {
		return application.SubtoolRunResult{}, err
	}
	issues := make([]application.RawLintIssue, len(decoded))
	for i, d := range decoded {
		issues[i] = application.RawLintIssue{
			File: d.File, StartLine: d.StartLine, EndLine: d.EndLine, Column: d.Column, RuleName: d.RuleName,
		}
	}
	return application.SubtoolRunResult{Issues: issues}, nil
}

// ExtractTargets trích ánh xạ dải dòng -> đối tượng bảng qua pgparse WASM.
func (a *FSLockLinterAdapter) ExtractTargets(sqlText string) []application.TargetLineSpan {
	raw := ExtractSQLTargets(sqlText)
	out := make([]application.TargetLineSpan, len(raw))
	for i, t := range raw {
		out[i] = application.TargetLineSpan{
			StartLine: t.StartLine, EndLine: t.EndLine, Schema: t.Schema, Table: t.Table, Operation: t.Operation,
			IndexName: t.IndexName, Columns: t.Columns, IsUnique: t.IsUnique, OnOnly: t.OnOnly, IsPartitioned: t.IsPartitioned,
		}
	}
	return out
}
