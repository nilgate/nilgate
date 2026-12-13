package infrastructure

import (
	"bytes"
	"context"
	"io"
	"os/exec"
	"strconv"
	"strings"
)

type gitTreeEntry struct {
	mode    string
	objType string
	oid     string
	path    string
}

func hasSupabaseConfigInGit(ctx context.Context, workDir, baseSHA string) (bool, error) {
	dirEntry, found, err := lsGitTreeEntry(ctx, workDir, baseSHA, supabaseDirName)
	if err != nil || !found {
		return false, err
	}
	if dirEntry.objType != "tree" || dirEntry.mode != "040000" {
		return false, nil
	}
	entry, found, err := lsGitTreeEntry(ctx, workDir, baseSHA, supabaseConfigRelPath)
	if err != nil || !found {
		return false, err
	}
	return isRegularGitBlob(entry), nil
}

func scanGitSQLHistory(ctx context.Context, workDir, baseSHA string, paths []string) (bool, error) {
	for _, relPath := range paths {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		cleanRel, err := validateCleanRepoPath(relPath)
		if err != nil {
			return false, err
		}
		raw, found, err := readGitRegularBlob(ctx, workDir, baseSHA, cleanRel)
		if err != nil {
			return false, err
		}
		if !found {
			continue
		}
		hit, err := sqlContainsRLSActivation(cleanRel, string(raw))
		if err != nil || hit {
			return hit, err
		}
	}
	return false, nil
}

func readGitRegularBlob(ctx context.Context, workDir, baseSHA, cleanRel string) ([]byte, bool, error) {
	if err := checkGitParentDirs(ctx, workDir, baseSHA, cleanRel); err != nil {
		return nil, false, err
	}
	entry, found, err := lsGitTreeEntry(ctx, workDir, baseSHA, cleanRel)
	if err != nil || !found {
		return nil, false, err
	}
	if !isRegularGitBlob(entry) {
		return nil, false, errUnsafeSQLFile
	}
	sizeRaw, err := runGitCommandBytes(ctx, workDir, "cat-file", "-s", entry.oid)
	if err != nil {
		return nil, false, errGitTreeReadFailed
	}
	size, err := strconv.ParseInt(strings.TrimSpace(string(sizeRaw)), 10, 64)
	if err != nil || size < 0 {
		return nil, false, errGitTreeReadFailed
	}
	if size > maxRLSFileBytes {
		return nil, false, errSQLFileTooLarge
	}
	raw, err := readGitBlobLimited(ctx, workDir, entry.oid)
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

func checkGitParentDirs(ctx context.Context, workDir, baseSHA, cleanRel string) error {
	parts := strings.Split(cleanRel, "/")
	for i := 0; i < len(parts)-1; i++ {
		prefix := strings.Join(parts[:i+1], "/")
		entry, found, err := lsGitTreeEntry(ctx, workDir, baseSHA, prefix)
		if err != nil {
			return err
		}
		if !found {
			return nil
		}
		if entry.objType != "tree" || entry.mode != "040000" {
			return errUnsafeSQLFile
		}
	}
	return nil
}

func lsGitTreeEntry(ctx context.Context, workDir, baseSHA, relPath string) (gitTreeEntry, bool, error) {
	if !isValidHexOID(baseSHA) {
		return gitTreeEntry{}, false, errGitTreeReadFailed
	}
	out, err := runGitCommandBytes(ctx, workDir, "--literal-pathspecs", "ls-tree", "-z", baseSHA, "--", relPath)
	if err != nil {
		return gitTreeEntry{}, false, errGitTreeReadFailed
	}
	rawEntry := bytes.TrimSuffix(out, []byte{0})
	if len(rawEntry) == 0 {
		return gitTreeEntry{}, false, nil
	}
	if idx := bytes.IndexByte(rawEntry, 0); idx >= 0 {
		rawEntry = rawEntry[:idx]
	}
	meta, entryPath, ok := strings.Cut(string(rawEntry), "\t")
	if !ok || entryPath != relPath {
		return gitTreeEntry{}, false, nil
	}
	fields := strings.Fields(meta)
	if len(fields) != 3 {
		return gitTreeEntry{}, false, errGitTreeReadFailed
	}
	return gitTreeEntry{mode: fields[0], objType: fields[1], oid: fields[2], path: entryPath}, true, nil
}

func readGitBlobLimited(ctx context.Context, workDir, oid string) ([]byte, error) {
	if !isValidHexOID(oid) {
		return nil, errGitTreeReadFailed
	}
	// #nosec G204 -- lệnh git khóa cứng và oid đã xác thực chuỗi hex hợp lệ
	cmd := exec.CommandContext(ctx, "git", "-C", workDir, "cat-file", "blob", oid)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, errGitTreeReadFailed
	}
	if err := cmd.Start(); err != nil {
		return nil, errGitTreeReadFailed
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, maxRLSFileBytes+1))
	waitErr := cmd.Wait()
	if readErr != nil || waitErr != nil {
		return nil, errGitTreeReadFailed
	}
	if int64(len(data)) > maxRLSFileBytes {
		return nil, errSQLFileTooLarge
	}
	return data, nil
}

func runGitCommandBytes(ctx context.Context, workDir string, subArgs ...string) ([]byte, error) {
	args := append([]string{"-C", workDir}, subArgs...)
	// #nosec G204 -- các tham số git đã khóa cứng lệnh con, xác thực commitSHA/oid hex và dùng --literal-pathspecs
	cmd := exec.CommandContext(ctx, "git", args...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return stdout.Bytes(), nil
}

func isRegularGitBlob(entry gitTreeEntry) bool {
	return entry.objType == "blob" && (entry.mode == "100644" || entry.mode == "100755") && isValidHexOID(entry.oid)
}

func isValidHexOID(oid string) bool {
	if len(oid) != 40 && len(oid) != 64 {
		return false
	}
	for i := 0; i < len(oid); i++ {
		c := oid[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
