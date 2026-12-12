package benchharness

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func verifyNoParentSymlink(dir string) error {
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("không kiểm tra được thư mục cha manifest: %w", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return errors.New("từ chối thư mục cha manifest là symlink hoặc không phải thư mục")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	anchor := trustedManifestAnchor(absDir)
	rel, err := filepath.Rel(anchor, absDir)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return nil
	}
	cur := anchor
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		st, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("không kiểm tra được chặng thư mục %q: %w", cur, err)
		}
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return fmt.Errorf("từ chối đường dẫn manifest đi qua symlink tại %q", cur)
		}
	}
	return nil
}

func trustedManifestAnchor(absDir string) string {
	candidates := []string{os.TempDir(), "/tmp"}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, cwd)
	}
	best := filepath.VolumeName(absDir) + string(filepath.Separator)
	for _, raw := range candidates {
		abs, err := filepath.Abs(raw)
		if err != nil {
			continue
		}
		variants := []string{filepath.Clean(abs)}
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			variants = append(variants, filepath.Clean(resolved))
		}
		for _, cand := range variants {
			rel, err := filepath.Rel(cand, absDir)
			if err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))) && len(cand) > len(best) {
				best = cand
			}
		}
	}
	return best
}
