package gitdiff

import (
	"bytes"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// ChangeStatus biểu diễn mã trạng thái thay đổi tệp chuẩn của `git diff --name-status`.
type ChangeStatus string

const (
	StatusAdded      ChangeStatus = "A"
	StatusCopied     ChangeStatus = "C"
	StatusModified   ChangeStatus = "M"
	StatusRenamed    ChangeStatus = "R"
	StatusDeleted    ChangeStatus = "D"
	StatusTypeChange ChangeStatus = "T"
)

// FileChange mô tả chi tiết một sự kiện thay đổi tệp (kèm OldPath cho đổi tên R và sao chép C).
type FileChange struct {
	Status  ChangeStatus
	Path    string
	OldPath string
	Score   int
}

// Result mô tả tập tệp thay đổi so với merge-base của BaseRef.
type Result struct {
	BaseRef   string
	MergeBase string
	Files     map[string]bool // đường dẫn hiện tồn tại trong working tree (A/C/M/R.Path/T + untracked; không gồm D)
	Changes   []FileChange    // danh sách đầy đủ sự kiện A/C/M/R/D/T kể cả OldPath và tệp bị xóa
}

// ChangedFiles phân giải merge-base với baseRef và thu thập đầy đủ thay đổi A/C/M/R/D/T
// bằng `git diff --relative --name-status -z --find-renames --find-copies` cùng tệp untracked (`ls-files -z`).
func ChangedFiles(workDir, baseRef string) (*Result, error) {
	if !isSafeGitRef(baseRef) {
		return nil, fmt.Errorf("invalid baseRef %q", baseRef)
	}

	baseSHAOut, err := runGitBytes(workDir, "rev-parse", "--verify", "--quiet", baseRef+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("resolve baseRef %q: %w", baseRef, err)
	}
	baseSHA := strings.TrimSpace(string(baseSHAOut))
	if !isValidHexSHA(baseSHA) {
		return nil, fmt.Errorf("resolved baseRef %q is not a valid commit SHA", baseRef)
	}

	mbOut, err := runGitBytes(workDir, "merge-base", baseSHA, "HEAD")
	if err != nil {
		return nil, fmt.Errorf("resolve merge-base with %q (ensure full git history / fetch-depth: 0): %w", baseRef, err)
	}
	mergeBase := strings.TrimSpace(string(mbOut))
	if !isValidHexSHA(mergeBase) {
		return nil, fmt.Errorf("resolved merge-base for %q is not a valid commit SHA", baseRef)
	}

	diffOut, err := runGitBytes(workDir, "diff", "--relative", "--name-status", "-z", "--find-renames", "--find-copies", mergeBase)
	if err != nil {
		return nil, fmt.Errorf("git diff from merge-base %s: %w", mergeBase, err)
	}
	changes, err := parseNameStatusZ(diffOut)
	if err != nil {
		return nil, err
	}

	untrackedOut, err := runGitBytes(workDir, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, fmt.Errorf("git ls-files untracked: %w", err)
	}
	files, merged := mergeUntrackedFiles(changes, untrackedOut)

	return &Result{
		BaseRef:   baseRef,
		MergeBase: mergeBase,
		Files:     files,
		Changes:   merged,
	}, nil
}

// mergeUntrackedFiles hợp nhất tệp untracked vào Files và Changes; nếu đường dẫn từng bị xóa (D)
// rồi tạo lại trên đĩa thì gộp thành StatusModified thay vì sinh 2 bản ghi D + A xung đột.
func mergeUntrackedFiles(changes []FileChange, untrackedOut []byte) (map[string]bool, []FileChange) {
	files := make(map[string]bool, len(changes))
	deletedIdx := make(map[string]int)
	for i, ch := range changes {
		if ch.Status == StatusDeleted {
			deletedIdx[ch.Path] = i
			continue
		}
		if ch.Path != "" {
			files[ch.Path] = true
		}
	}
	for _, raw := range bytes.Split(untrackedOut, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		p := normalizeDiffPath(string(raw))
		if p == "" || files[p] {
			continue
		}
		files[p] = true
		if idx, wasDeleted := deletedIdx[p]; wasDeleted {
			changes[idx].Status = StatusModified
			delete(deletedIdx, p)
			continue
		}
		changes = append(changes, FileChange{Status: StatusAdded, Path: p})
	}
	return files, changes
}

func isSafeGitRef(ref string) bool {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, "^") {
		return false
	}
	for _, r := range ref {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func isValidHexSHA(sha string) bool {
	if len(sha) != 40 && len(sha) != 64 {
		return false
	}
	for i := 0; i < len(sha); i++ {
		c := sha[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// parseNameStatusZ giải mã đầu ra NUL-delimited của `git diff --name-status -z`.
func parseNameStatusZ(data []byte) ([]FileChange, error) {
	if len(data) == 0 {
		return make([]FileChange, 0), nil
	}
	tokens := bytes.Split(bytes.TrimSuffix(data, []byte{0}), []byte{0})
	changes := make([]FileChange, 0, len(tokens)/2)
	for i := 0; i < len(tokens); {
		statusTok := string(tokens[i])
		if statusTok == "" {
			i++
			continue
		}
		code := ChangeStatus(statusTok[:1])
		score := 0
		if len(statusTok) > 1 {
			if parsed, err := strconv.Atoi(statusTok[1:]); err == nil {
				score = parsed
			}
		}
		if code == StatusRenamed || code == StatusCopied {
			if i+2 >= len(tokens) {
				return nil, fmt.Errorf("malformed git diff -z rename/copy record at token %d", i)
			}
			oldPath := normalizeDiffPath(string(tokens[i+1]))
			newPath := normalizeDiffPath(string(tokens[i+2]))
			if oldPath == "" || newPath == "" {
				return nil, fmt.Errorf("empty path in git diff -z rename/copy record at token %d", i)
			}
			changes = append(changes, FileChange{Status: code, OldPath: oldPath, Path: newPath, Score: score})
			i += 3
			continue
		}
		if i+1 >= len(tokens) {
			return nil, fmt.Errorf("malformed git diff -z record at token %d", i)
		}
		path := normalizeDiffPath(string(tokens[i+1]))
		if path == "" {
			return nil, fmt.Errorf("empty path in git diff -z record at token %d", i)
		}
		changes = append(changes, FileChange{Status: code, Path: path, Score: score})
		i += 2
	}
	return changes, nil
}

// normalizeDiffPath chuẩn hóa dấu phân tách sang `/` mà không cắt khoảng trắng hợp lệ trong tên tệp.
func normalizeDiffPath(p string) string {
	slash := filepath.ToSlash(p)
	for strings.HasPrefix(slash, "./") {
		slash = slash[2:]
	}
	return slash
}

func runGitBytes(workDir string, args ...string) ([]byte, error) {
	fullArgs := append([]string{"-C", workDir}, args...)
	cmd := exec.Command("git", fullArgs...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(errBuf.String()))
	}
	return out.Bytes(), nil
}
