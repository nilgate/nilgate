package infrastructure

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os/exec"
	"strconv"
	"strings"
)

func lsGitTreeEntriesMap(ctx context.Context, workDir, baseSHA string, relPaths []string) (map[string]gitTreeEntry, error) {
	if !isValidHexOID(baseSHA) {
		return nil, errGitTreeReadFailed
	}
	outMap := make(map[string]gitTreeEntry, len(relPaths))
	for start := 0; start < len(relPaths); start += gitLsTreeChunkSize {
		end := min(start+gitLsTreeChunkSize, len(relPaths))
		args := make([]string, 0, 5+(end-start))
		args = append(args, "--literal-pathspecs", "ls-tree", "-z", baseSHA, "--")
		args = append(args, relPaths[start:end]...)
		raw, err := runGitCommandBytes(ctx, workDir, args...)
		if err != nil {
			return nil, errGitTreeReadFailed
		}
		if err := parseGitLsTreeIntoMap(raw, outMap); err != nil {
			return nil, err
		}
	}
	return outMap, nil
}

func parseGitLsTreeIntoMap(raw []byte, outMap map[string]gitTreeEntry) error {
	for _, chunk := range bytes.Split(raw, []byte{0}) {
		if len(chunk) == 0 {
			continue
		}
		meta, entryPath, ok := strings.Cut(string(chunk), "\t")
		if !ok || entryPath == "" {
			return errGitTreeReadFailed
		}
		fields := strings.Fields(meta)
		if len(fields) != 3 {
			return errGitTreeReadFailed
		}
		outMap[entryPath] = gitTreeEntry{mode: fields[0], objType: fields[1], oid: fields[2], path: entryPath}
	}
	return nil
}

func fetchGitBlobsBatch(ctx context.Context, workDir string, targets []namedSQLBlob) error {
	// #nosec G204 -- lệnh cố định git cat-file --batch trên workDir, mọi OID đã xác thực hex
	cmd := exec.CommandContext(ctx, "git", "-C", workDir, "cat-file", "--batch")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return errGitTreeReadFailed
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return errGitTreeReadFailed
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return errGitTreeReadFailed
	}
	if err := streamBatchTargets(ctx, stdin, stdout, targets); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return err
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		_ = stdout.Close()
		return errGitTreeReadFailed
	}
	_ = stdout.Close()
	return nil
}

func streamBatchTargets(ctx context.Context, stdin io.Writer, stdout io.Reader, targets []namedSQLBlob) error {
	reader := bufio.NewReaderSize(stdout, 64*1024)
	for i := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := io.WriteString(stdin, targets[i].oid+"\n"); err != nil {
			return errGitTreeReadFailed
		}
		header, err := reader.ReadString('\n')
		if err != nil {
			return errGitTreeReadFailed
		}
		size, err := parseGitBatchHeader(header)
		if err != nil {
			return err
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(reader, buf); err != nil {
			return errGitTreeReadFailed
		}
		if trailer, err := reader.ReadByte(); err != nil || trailer != '\n' {
			return errGitTreeReadFailed
		}
		targets[i].raw = buf
	}
	return nil
}

func parseGitBatchHeader(header string) (int64, error) {
	fields := strings.Fields(strings.TrimRight(header, "\r\n"))
	if len(fields) != 3 || fields[1] != "blob" {
		return 0, errGitTreeReadFailed
	}
	size, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || size < 0 {
		return 0, errGitTreeReadFailed
	}
	if size > maxRLSFileBytes {
		return 0, errSQLFileTooLarge
	}
	return size, nil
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
