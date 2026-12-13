package infrastructure

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strings"
)

func hasSupabaseConfigInWorkDir(root *os.Root) (bool, error) {
	dirInfo, err := root.Lstat(supabaseDirName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return false, nil
	}
	fileInfo, err := root.Lstat(supabaseConfigRelPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return fileInfo.Mode().IsRegular(), nil
}

func scanWorkDirSQLHistory(ctx context.Context, root *os.Root, paths []string) (bool, error) {
	for _, relPath := range paths {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		cleanRel, raw, err := readWorkDirSQLFile(root, relPath)
		if err != nil {
			return false, err
		}
		hit, err := sqlContainsRLSActivation(cleanRel, string(raw))
		if err != nil || hit {
			return hit, err
		}
	}
	return false, nil
}

func readWorkDirSQLFile(root *os.Root, relPath string) (string, []byte, error) {
	cleanRel, err := validateCleanRepoPath(relPath)
	if err != nil {
		return "", nil, err
	}
	if err := checkWorkDirParentChain(root, cleanRel); err != nil {
		return "", nil, err
	}
	info, err := root.Lstat(cleanRel)
	if err != nil {
		return "", nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", nil, errUnsafeSQLFile
	}
	f, err := root.Open(cleanRel)
	if err != nil {
		return "", nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxRLSFileBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return "", nil, readErr
	}
	if closeErr != nil {
		return "", nil, closeErr
	}
	if int64(len(data)) > maxRLSFileBytes {
		return "", nil, errSQLFileTooLarge
	}
	return cleanRel, data, nil
}

func checkWorkDirParentChain(root *os.Root, cleanRel string) error {
	parts := strings.Split(cleanRel, "/")
	for i := 0; i < len(parts)-1; i++ {
		prefix := strings.Join(parts[:i+1], "/")
		info, err := root.Lstat(prefix)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errUnsafeSQLFile
		}
	}
	return nil
}

func validateCleanRepoPath(relPath string) (string, error) {
	if relPath == "" || strings.ContainsRune(relPath, 0) || strings.Contains(relPath, "\\") {
		return "", errInvalidRepoPath
	}
	if strings.HasPrefix(relPath, "/") || (len(relPath) >= 2 && relPath[1] == ':') {
		return "", errInvalidRepoPath
	}
	for _, seg := range strings.Split(relPath, "/") {
		if seg == ".." {
			return "", errInvalidRepoPath
		}
	}
	cleaned := path.Clean(relPath)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", errInvalidRepoPath
	}
	return cleaned, nil
}
