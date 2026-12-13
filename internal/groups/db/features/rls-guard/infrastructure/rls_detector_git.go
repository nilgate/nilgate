package infrastructure

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
)

const gitLsTreeChunkSize = 256

type gitTreeEntry struct {
	mode    string
	objType string
	oid     string
	path    string
}

type namedSQLBlob struct {
	relPath string
	oid     string
	raw     []byte
}

func hasSupabaseConfigInGit(ctx context.Context, workDir, baseSHA string) (bool, error) {
	dirEntries, err := lsGitTreeEntriesMap(ctx, workDir, baseSHA, []string{supabaseDirName})
	if err != nil {
		return false, err
	}
	dirEntry, ok := dirEntries[supabaseDirName]
	if !ok || dirEntry.objType != "tree" || dirEntry.mode != "040000" {
		return false, nil
	}
	fileEntries, err := lsGitTreeEntriesMap(ctx, workDir, baseSHA, []string{supabaseConfigRelPath})
	if err != nil {
		return false, err
	}
	fileEntry, ok := fileEntries[supabaseConfigRelPath]
	if !ok {
		return false, nil
	}
	return isRegularGitBlob(fileEntry), nil
}

func scanGitSQLHistory(ctx context.Context, workDir, baseSHA string, paths []string) (bool, error) {
	blobs, err := loadGitRegularBlobsBatch(ctx, workDir, baseSHA, paths)
	if err != nil {
		return false, err
	}
	for _, b := range blobs {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		hit, err := sqlContainsRLSActivation(b.relPath, string(b.raw))
		if err != nil || hit {
			return hit, err
		}
	}
	return false, nil
}

func loadGitRegularBlobsBatch(ctx context.Context, workDir, baseSHA string, paths []string) ([]namedSQLBlob, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	cleanPaths, parentsByDepth, err := prepareGitBatchQueries(paths)
	if err != nil {
		return nil, err
	}
	for _, levelDirs := range parentsByDepth {
		parentEntries, err := lsGitTreeEntriesMap(ctx, workDir, baseSHA, levelDirs)
		if err != nil {
			return nil, err
		}
		for _, dir := range levelDirs {
			if entry, ok := parentEntries[dir]; ok && (entry.objType != "tree" || entry.mode != "040000") {
				return nil, errUnsafeSQLFile
			}
		}
	}
	fileEntries, err := lsGitTreeEntriesMap(ctx, workDir, baseSHA, cleanPaths)
	if err != nil {
		return nil, err
	}

	var targets []namedSQLBlob
	for _, cleanRel := range cleanPaths {
		entry, ok := fileEntries[cleanRel]
		if !ok {
			continue
		}
		if !isRegularGitBlob(entry) {
			return nil, errUnsafeSQLFile
		}
		targets = append(targets, namedSQLBlob{relPath: cleanRel, oid: entry.oid})
	}
	if len(targets) == 0 {
		return nil, nil
	}
	if err := fetchGitBlobsBatch(ctx, workDir, targets); err != nil {
		return nil, err
	}
	return targets, nil
}

func prepareGitBatchQueries(paths []string) ([]string, [][]string, error) {
	cleanPaths := make([]string, 0, len(paths))
	parentSet := make(map[string]bool)
	var byDepth [][]string
	for _, relPath := range paths {
		cleanRel, err := validateCleanRepoPath(relPath)
		if err != nil {
			return nil, nil, err
		}
		cleanPaths = append(cleanPaths, cleanRel)
		parts := strings.Split(cleanRel, "/")
		for i := 0; i < len(parts)-1; i++ {
			for len(byDepth) <= i {
				byDepth = append(byDepth, nil)
			}
			prefix := strings.Join(parts[:i+1], "/")
			if !parentSet[prefix] {
				parentSet[prefix] = true
				byDepth[i] = append(byDepth[i], prefix)
			}
		}
	}
	return cleanPaths, byDepth, nil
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
