package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func evalSymlinksOrSelf(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(p)
}

// resolveCanonicalTarget tìm tổ tiên sâu nhất đang tồn tại của absTarget,
// phân giải symlink qua EvalSymlinks rồi ghép lại phần hậu tố chưa tồn tại.
func resolveCanonicalTarget(absTarget string) string {
	cur := filepath.Clean(absTarget)
	var suffix []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved := evalSymlinksOrSelf(cur)
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return filepath.Clean(resolved)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(absTarget)
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

func gitTopLevel(dir string) string {
	if dir == "" {
		return ""
	}
	cur := filepath.Clean(dir)
	for {
		if info, err := os.Stat(cur); err == nil && info.IsDir() {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
	cmd := exec.Command("git", "-C", cur, "rev-parse", "--show-toplevel")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return ""
	}
	return filepath.Clean(strings.TrimSpace(out.String()))
}

// isTrackedInAnyRepo kiểm tra đích có trùng tệp git-tracked ở gốc repo thật của workDir
// hoặc gốc repo bao quanh canonicalTarget (chống cả biến thể hoa/thường trên macOS/Windows).
func isTrackedInAnyRepo(absWorkDir, absTarget string) bool {
	canonicalTarget := resolveCanonicalTarget(absTarget)
	roots := uniqueNonEmptyStrings(
		gitTopLevel(absWorkDir),
		gitTopLevel(filepath.Dir(canonicalTarget)),
	)
	for _, root := range roots {
		realRoot := evalSymlinksOrSelf(root)
		rel, ok := relativeInsideDir(realRoot, canonicalTarget)
		if !ok {
			rel, ok = relativeInsideDir(root, canonicalTarget)
		}
		if !ok {
			continue
		}
		if isGitTrackedPath(realRoot, rel) {
			return true
		}
	}
	return false
}

func isGitTrackedPath(repoRoot, repoRel string) bool {
	cmd := exec.Command("git", "-C", repoRoot, "ls-files", "-z")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return false
	}
	caseInsensitive := isCaseInsensitiveRepo(repoRoot)
	for _, raw := range bytes.Split(out.Bytes(), []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		tracked := filepath.ToSlash(string(raw))
		if tracked == repoRel || (caseInsensitive && strings.EqualFold(tracked, repoRel)) {
			return true
		}
	}
	return false
}

func isCaseInsensitiveRepo(repoRoot string) bool {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return true
	}
	cmd := exec.Command("git", "-C", repoRoot, "config", "--bool", "--get", "core.ignorecase")
	var out bytes.Buffer
	cmd.Stdout = &out
	return cmd.Run() == nil && strings.TrimSpace(out.String()) == "true"
}

func uniqueNonEmptyStrings(items ...string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}
