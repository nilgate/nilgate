package infrastructure

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"slices"
	"strings"

	"github.com/nilgate/nilgate/internal/config"
)

type gitTreeEntry struct {
	mode    string
	objType string
	oid     string
	path    string
}

type gitTreeReader struct {
	workDir       string
	commitSHA     string
	maxBytes      int64
	blobOIDByPath map[string]string

	batchCmd     *exec.Cmd
	batchStdin   io.WriteCloser
	batchStdout  io.ReadCloser
	batchReader  *bufio.Reader
	batchAborted bool
}

func newGitTreeReader(workDir, baseRef string) (*gitTreeReader, error) {
	sha, err := config.ResolveCommitSHA(workDir, baseRef)
	if err != nil {
		return nil, err
	}
	return &gitTreeReader{
		workDir:       workDir,
		commitSHA:     sha,
		maxBytes:      maxMigrationFileBytes,
		blobOIDByPath: make(map[string]string),
	}, nil
}

// Close đóng phiên git cat-file --batch; nếu phiên bị hủy giữa chừng thì kết thúc tiến trình để chống deadlock và zombie.
func (r *gitTreeReader) Close() error {
	if r == nil || r.batchCmd == nil {
		return nil
	}
	cmd := r.batchCmd
	stdin := r.batchStdin
	stdout := r.batchStdout
	aborted := r.batchAborted
	r.batchCmd, r.batchStdin, r.batchStdout, r.batchReader = nil, nil, nil, nil
	r.batchAborted = false

	if stdin != nil {
		_ = stdin.Close()
	}
	if aborted {
		if stdout != nil {
			_ = stdout.Close()
		}
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return nil
	}
	waitErr := cmd.Wait()
	if stdout != nil {
		_ = stdout.Close()
	}
	return waitErr
}

func (r *gitTreeReader) ListDirFiles(ctx context.Context, dir string) (bool, []string, error) {
	if err := ctx.Err(); err != nil {
		return false, nil, err
	}
	cleanDir, err := validateCleanRepoDir(dir)
	if err != nil {
		return false, nil, err
	}
	exists, err := r.checkGitDirChain(ctx, cleanDir)
	if err != nil || !exists {
		return false, nil, err
	}
	raw, err := r.runGitBytes(ctx, "--literal-pathspecs", "ls-tree", "-r", "-z", r.commitSHA, "--", cleanDir)
	if err != nil {
		return false, nil, err
	}
	entries, err := parseGitTreeEntries(raw)
	if err != nil {
		return false, nil, err
	}
	files := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.objType != "blob" || (e.mode != "100644" && e.mode != "100755") || !isValidHexOID(e.oid) {
			return false, nil, errUnsupportedEntry
		}
		r.blobOIDByPath[e.path] = e.oid
		files = append(files, e.path)
	}
	slices.Sort(files)
	return true, files, nil
}

func (r *gitTreeReader) checkGitDirChain(ctx context.Context, cleanDir string) (bool, error) {
	parts := strings.Split(cleanDir, "/")
	for i := range parts {
		prefix := strings.Join(parts[:i+1], "/")
		raw, err := r.runGitBytes(ctx, "--literal-pathspecs", "ls-tree", "-z", r.commitSHA, "--", prefix)
		if err != nil {
			return false, err
		}
		entries, err := parseGitTreeEntries(raw)
		if err != nil {
			return false, err
		}
		if len(entries) == 0 {
			return false, nil
		}
		found := false
		for _, e := range entries {
			if e.path == prefix {
				if e.objType != "tree" || e.mode != "040000" {
					return false, errUnsafeFileEntry
				}
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
	}
	return true, nil
}

func (r *gitTreeReader) ReadFile(ctx context.Context, relPath string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	oid, ok := r.blobOIDByPath[relPath]
	if !ok || !isValidHexOID(oid) {
		return nil, errUnsupportedEntry
	}
	if err := r.ensureBatchProcess(ctx); err != nil {
		return nil, err
	}
	if _, err := io.WriteString(r.batchStdin, oid+"\n"); err != nil {
		return nil, r.abortBatch(err)
	}
	header, err := r.batchReader.ReadString('\n')
	if err != nil {
		return nil, r.abortBatch(err)
	}
	size, err := parseBatchBlobHeader(header, r.maxBytes)
	if err != nil {
		return nil, r.abortBatch(err)
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r.batchReader, buf); err != nil {
		return nil, r.abortBatch(err)
	}
	trailer, err := r.batchReader.ReadByte()
	if err != nil || trailer != '\n' {
		return nil, r.abortBatch(errors.New("thiếu ký tự kết thúc dòng trong git cat-file --batch"))
	}
	return buf, nil
}

func (r *gitTreeReader) runGitBytes(ctx context.Context, subArgs ...string) ([]byte, error) {
	args := append([]string{"-C", r.workDir}, subArgs...)
	// #nosec G204 -- các tham số git đã khóa cứng lệnh con, xác thực commitSHA hex và dùng --literal-pathspecs
	cmd := exec.CommandContext(ctx, "git", args...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return stdout.Bytes(), nil
}
