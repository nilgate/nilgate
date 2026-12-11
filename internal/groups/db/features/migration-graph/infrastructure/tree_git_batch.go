package infrastructure

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
)

func (r *gitTreeReader) ensureBatchProcess(ctx context.Context) error {
	if r.batchCmd != nil {
		return nil
	}
	// #nosec G204 -- lệnh cố định git cat-file --batch trên workDir, mọi OID đầu vào đều đã xác thực hex
	cmd := exec.CommandContext(ctx, "git", "-C", r.workDir, "cat-file", "--batch")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return err
	}
	r.batchCmd = cmd
	r.batchStdin = stdin
	r.batchStdout = stdout
	r.batchReader = bufio.NewReaderSize(stdout, 64*1024)
	return nil
}

func (r *gitTreeReader) abortBatch(cause error) error {
	r.batchAborted = true
	_ = r.Close()
	return cause
}

func parseBatchBlobHeader(header string, maxBytes int64) (int64, error) {
	fields := strings.Fields(strings.TrimRight(header, "\r\n"))
	if len(fields) != 3 || fields[1] != "blob" {
		return 0, errUnsupportedEntry
	}
	size, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || size < 0 {
		return 0, errUnsupportedEntry
	}
	if size > maxBytes {
		return 0, errFileTooLarge
	}
	return size, nil
}

func parseGitTreeEntries(raw []byte) ([]gitTreeEntry, error) {
	var out []gitTreeEntry
	for _, chunk := range bytes.Split(raw, []byte{0}) {
		if len(chunk) == 0 {
			continue
		}
		meta, entryPath, ok := strings.Cut(string(chunk), "\t")
		if !ok || entryPath == "" {
			return nil, errors.New("đầu ra git ls-tree -z không hợp lệ")
		}
		fields := strings.Fields(meta)
		if len(fields) != 3 {
			return nil, errors.New("siêu dữ liệu git ls-tree -z không hợp lệ")
		}
		out = append(out, gitTreeEntry{mode: fields[0], objType: fields[1], oid: fields[2], path: entryPath})
	}
	return out, nil
}

func isValidHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
