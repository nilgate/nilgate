package infrastructure

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/application"
)

const maxTxRefSQLReadBytes int64 = 16 << 20

// FSTxRefsAdapter triển khai application.TxRefsSourcePort đọc SQL an toàn qua os.OpenRoot và quét TS 0-exec.
type FSTxRefsAdapter struct {
	workDir string
}

var _ application.TxRefsSourcePort = (*FSTxRefsAdapter)(nil)

// NewFSTxRefsAdapter khởi tạo adapter hạ tầng cho use case CheckTxAndReferences.
func NewFSTxRefsAdapter(workDir string) *FSTxRefsAdapter {
	return &FSTxRefsAdapter{workDir: workDir}
}

// LoadAndExtractSQL đọc tệp SQL chống symlink trong workDir rồi trích AST giao dịch/DDL qua pgparse WASM.
func (a *FSTxRefsAdapter) LoadAndExtractSQL(ctx context.Context, relPath string) (application.ExtractedSQLFile, *application.SQLParseFailure, error) {
	if ctx != nil && ctx.Err() != nil {
		return application.ExtractedSQLFile{}, nil, ctx.Err()
	}
	raw, err := readRepoFileSafe(a.workDir, relPath)
	if err != nil {
		return application.ExtractedSQLFile{}, nil, err
	}
	ext, pf := ExtractSQLTxAndRefs(relPath, string(raw))
	return ext, pf, nil
}

// ScanTypeScript quét tĩnh tệp TypeScript trong workDir (0-exec) và ánh xạ sang DTO application.
func (a *FSTxRefsAdapter) ScanTypeScript(ctx context.Context) (application.TSScanOutput, error) {
	res, err := ScanRepoTypeScript(ctx, a.workDir)
	if err != nil {
		return application.TSScanOutput{}, err
	}
	return application.TSScanOutput{
		StaticRefs:       res.StaticRefs,
		DynamicRefs:      res.DynamicRefs,
		ScannedFileCount: res.ScannedFileCount,
	}, nil
}

func readRepoFileSafe(workDir, relPath string) ([]byte, error) {
	cleanRel := path.Clean(strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/"))
	if cleanRel == "" || cleanRel == "." || strings.HasPrefix(cleanRel, "/") || strings.HasPrefix(cleanRel, "..") {
		return nil, fmt.Errorf("invalid relative sql path")
	}
	root, err := os.OpenRoot(workDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	osRel := filepath.FromSlash(cleanRel)
	info, err := root.Lstat(osRel)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || info.Size() > maxTxRefSQLReadBytes {
		return nil, fmt.Errorf("unsafe or oversized sql file")
	}
	f, err := root.Open(osRel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxTxRefSQLReadBytes+1))
	if err != nil || int64(len(data)) > maxTxRefSQLReadBytes {
		return nil, fmt.Errorf("failed to read sql file within size limit")
	}
	return data, nil
}
