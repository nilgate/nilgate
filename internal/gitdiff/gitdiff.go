package gitdiff

import (
	"bytes"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

// Result describes changed files relative to the merge-base with BaseRef.
type Result struct {
	BaseRef   string
	MergeBase string
	Files     map[string]bool // slash-normalized repository-relative paths (Added/Modified/Renamed)
}

// ChangedFiles resolves `git merge-base <baseRef> HEAD` and collects added,
// copied, modified, or renamed files in both committed PR changes and the
// current working tree. Returns an error when git metadata or baseRef is
// unavailable (callers should degrade to INCOMPLETE per D6, never silent PASS).
func ChangedFiles(workDir, baseRef string) (*Result, error) {
	if strings.TrimSpace(baseRef) == "" {
		return nil, fmt.Errorf("baseRef cannot be empty")
	}

	mbOut, err := runGit(workDir, "merge-base", baseRef, "HEAD")
	if err != nil {
		return nil, fmt.Errorf("resolve merge-base with %q (ensure full git history / fetch-depth: 0): %w", baseRef, err)
	}
	mergeBase := strings.TrimSpace(mbOut)

	// Diff against merge-base including working tree (staged + unstaged changes).
	diffOut, err := runGit(workDir, "diff", "--name-only", "--diff-filter=ACMR", mergeBase)
	if err != nil {
		return nil, fmt.Errorf("git diff from merge-base %s: %w", mergeBase, err)
	}

	// Also include untracked non-ignored files so local pre-commit runs see new migrations.
	untrackedOut, err := runGit(workDir, "ls-files", "--others", "--exclude-standard")
	if err != nil {
		return nil, fmt.Errorf("git ls-files untracked: %w", err)
	}

	files := make(map[string]bool)
	for _, raw := range append(strings.Split(diffOut, "\n"), strings.Split(untrackedOut, "\n")...) {
		clean := strings.TrimSpace(raw)
		if clean == "" {
			continue
		}
		files[filepath.ToSlash(filepath.Clean(clean))] = true
	}

	return &Result{
		BaseRef:   baseRef,
		MergeBase: mergeBase,
		Files:     files,
	}, nil
}

func runGit(workDir string, args ...string) (string, error) {
	fullArgs := append([]string{"-C", workDir}, args...)
	cmd := exec.Command("git", fullArgs...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(errBuf.String()))
	}
	return out.String(), nil
}
