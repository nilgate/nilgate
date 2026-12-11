package infrastructure

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// maxMigrationFileBytes là trần kích thước tệp an toàn (16 MiB); dùng var để unit test đặt ngưỡng nhỏ không cần ghi tệp 17 MiB.
var maxMigrationFileBytes int64 = 16 << 20

var (
	errInvalidRepoPath  = errors.New("đường dẫn kho không hợp lệ hoặc vượt khỏi gốc kho")
	errUnsafeFileEntry  = errors.New("phát hiện symlink hoặc tệp không thường không an toàn")
	errFileTooLarge     = errors.New("kích thước tệp vượt giới hạn an toàn 16 MiB")
	errUnsupportedEntry = errors.New("mục cây Git không phải tệp blob thường")
)

type treeReader interface {
	ListDirFiles(ctx context.Context, dir string) (bool, []string, error)
	ReadFile(ctx context.Context, relPath string) ([]byte, error)
	Close() error
}

type fsTreeReader struct {
	workDir string
	root    *os.Root
}

func newFSTreeReader(workDir string) (*fsTreeReader, error) {
	root, err := os.OpenRoot(workDir)
	if err != nil {
		return nil, fmt.Errorf("không thể mở thư mục gốc kho: %w", err)
	}
	return &fsTreeReader{workDir: workDir, root: root}, nil
}

func (r *fsTreeReader) Close() error {
	if r == nil || r.root == nil {
		return nil
	}
	return r.root.Close()
}

func (r *fsTreeReader) ListDirFiles(ctx context.Context, dir string) (bool, []string, error) {
	if err := ctx.Err(); err != nil {
		return false, nil, err
	}
	cleanDir, err := validateCleanRepoDir(dir)
	if err != nil {
		return false, nil, err
	}
	exists, err := r.checkDirChain(cleanDir)
	if err != nil || !exists {
		return false, nil, err
	}
	var files []string
	if err := r.walkDirStrict(ctx, cleanDir, &files); err != nil {
		return false, nil, err
	}
	slices.Sort(files)
	return true, files, nil
}

func (r *fsTreeReader) checkDirChain(cleanDir string) (bool, error) {
	parts := strings.Split(cleanDir, "/")
	for i := range parts {
		prefix := strings.Join(parts[:i+1], "/")
		info, err := os.Lstat(filepath.Join(r.workDir, filepath.FromSlash(prefix)))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			return false, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return false, errUnsafeFileEntry
		}
	}
	return true, nil
}

func (r *fsTreeReader) walkDirStrict(ctx context.Context, relDir string, out *[]string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	absDir := filepath.Join(r.workDir, filepath.FromSlash(relDir))
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		childRel := relDir + "/" + name
		info, err := os.Lstat(filepath.Join(absDir, name))
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errUnsafeFileEntry
		}
		if info.IsDir() {
			if err := r.walkDirStrict(ctx, childRel, out); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return errUnsafeFileEntry
		}
		*out = append(*out, childRel)
	}
	return nil
}

func (r *fsTreeReader) ReadFile(ctx context.Context, relPath string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanRel, err := validateCleanRepoFile(relPath)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(filepath.Join(r.workDir, filepath.FromSlash(cleanRel)))
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errUnsafeFileEntry
	}
	f, err := r.root.Open(cleanRel)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxMigrationFileBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(data)) > maxMigrationFileBytes {
		return nil, errFileTooLarge
	}
	return data, nil
}

func validateCleanRepoDir(dir string) (string, error) {
	if dir == "" || strings.ContainsRune(dir, 0) || strings.Contains(dir, "\\") {
		return "", errInvalidRepoPath
	}
	if strings.HasPrefix(dir, "/") || (len(dir) >= 2 && dir[1] == ':') {
		return "", errInvalidRepoPath
	}
	for _, seg := range strings.Split(dir, "/") {
		if seg == ".." {
			return "", errInvalidRepoPath
		}
	}
	cleaned := path.Clean(dir)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", errInvalidRepoPath
	}
	return cleaned, nil
}

func validateCleanRepoFile(relPath string) (string, error) {
	return validateCleanRepoDir(relPath)
}
