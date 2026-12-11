package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	// ErrCodeUnsafeOutputPath là mã lỗi chuẩn khi --output trỏ vào symlink hoặc tệp nguồn cần bảo vệ (BR-010).
	ErrCodeUnsafeOutputPath = "ERR_UNSAFE_OUTPUT_PATH"
	// ErrCodeOutputWriteFailed là mã lỗi chuẩn khi lỗi hệ thống tệp trong quá trình ghi báo cáo đầu ra.
	ErrCodeOutputWriteFailed = "ERR_OUTPUT_WRITE_FAILED"
)

// writeReportSafely xác minh đường dẫn đầu ra không qua symlink ở mọi độ sâu, không đè tệp nguồn/git-tracked,
// rồi ghi nguyên tử quyền 0600 vào đích.
func writeReportSafely(workDir, outPath string, data []byte) error {
	if strings.TrimSpace(outPath) == "" || strings.ContainsRune(outPath, '\x00') {
		return unsafeOutputPathError("output path cannot be empty")
	}
	absWorkDir, err := resolveAbsWorkDir(workDir)
	if err != nil {
		return outputWriteFailedError(err)
	}
	absTarget := outPath
	if !filepath.IsAbs(absTarget) {
		absTarget = filepath.Join(absWorkDir, outPath)
	}
	absTarget = filepath.Clean(absTarget)

	if err := validateOutputPathSafety(absWorkDir, absTarget); err != nil {
		return err
	}
	return atomicWriteReport(absWorkDir, absTarget, data)
}

func resolveAbsWorkDir(workDir string) (string, error) {
	if workDir == "" {
		return os.Getwd()
	}
	return filepath.Abs(workDir)
}

func validateOutputPathSafety(absWorkDir, absTarget string) error {
	if hasForbiddenPathPattern(absTarget) {
		return unsafeOutputPathError("target points to a protected .git, SQL, or config path")
	}
	if err := checkAllSymlinkSegments(absWorkDir, absTarget); err != nil {
		return err
	}
	if isTrackedInAnyRepo(absWorkDir, absTarget) {
		return unsafeOutputPathError("target points to a git-tracked repository file")
	}
	return nil
}

// hasForbiddenPathPattern chặn vô điều kiện mọi đích chứa chặng .git hoặc tệp .sql / nilgate.yaml (không phân biệt hoa/thường).
func hasForbiddenPathPattern(absTarget string) bool {
	slash := filepath.ToSlash(filepath.Clean(absTarget))
	for _, seg := range strings.Split(slash, "/") {
		if strings.EqualFold(seg, ".git") {
			return true
		}
	}
	base := strings.ToLower(filepath.Base(absTarget))
	if strings.HasSuffix(base, ".sql") {
		return true
	}
	switch base {
	case "nilgate.yaml", ".nilgate.yaml", "nilgate.yml", ".nilgate.yml":
		return true
	}
	return false
}

// checkAllSymlinkSegments chọn mốc gốc tin cậy dài nhất chứa absTarget (xử lý /var -> /private/var trên macOS)
// rồi duyệt os.Lstat toàn bộ từng chặng thành phần bên dưới tới tận nút lá.
func checkAllSymlinkSegments(absWorkDir, absTarget string) error {
	anchorReal, rel := pickDeepestTrustedAnchor(absWorkDir, absTarget)
	return inspectPathSegmentsInDir(anchorReal, rel)
}

func pickDeepestTrustedAnchor(absWorkDir, absTarget string) (string, string) {
	candidates := []string{
		gitTopLevel(absWorkDir),
		absWorkDir,
		os.TempDir(),
		"/tmp",
	}
	bestAnchor := ""
	bestRel := ""
	bestLen := -1
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		cleanCand := filepath.Clean(cand)
		realCand := evalSymlinksOrSelf(cleanCand)
		for _, probe := range []string{cleanCand, realCand} {
			rel, ok := relativeInsideDir(probe, absTarget)
			if !ok {
				continue
			}
			if len(realCand) > bestLen {
				bestLen = len(realCand)
				bestAnchor = realCand
				bestRel = rel
			}
		}
	}
	if bestLen >= 0 {
		return bestAnchor, bestRel
	}
	root := string(filepath.Separator)
	rel := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(absTarget)), "/")
	return root, rel
}

func relativeInsideDir(dir, target string) (string, bool) {
	rel, err := filepath.Rel(dir, target)
	if err != nil {
		return "", false
	}
	slash := filepath.ToSlash(filepath.Clean(rel))
	if slash == "" || slash == "." || slash == ".." || strings.HasPrefix(slash, "../") || strings.HasPrefix(slash, "/") {
		return "", false
	}
	return slash, true
}

func inspectPathSegmentsInDir(baseDir, rel string) error {
	parts := strings.Split(rel, "/")
	cur := baseDir
	for i, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return unsafeOutputPathError("unable to verify output path")
		}
		isLeaf := i == len(parts)-1
		if info.Mode()&os.ModeSymlink != 0 {
			return unsafeOutputPathError("refusing to follow symlink")
		}
		if !isLeaf && !info.IsDir() {
			return unsafeOutputPathError("parent path is not a directory")
		}
		if isLeaf && !info.Mode().IsRegular() {
			return unsafeOutputPathError("target is not a regular file")
		}
	}
	return nil
}

func atomicWriteReport(absWorkDir, absTarget string, data []byte) error {
	parentDir := filepath.Dir(absTarget)
	if err := os.MkdirAll(parentDir, 0o750); err != nil {
		return outputWriteFailedError(err)
	}
	if err := validateOutputPathSafety(absWorkDir, absTarget); err != nil {
		return err
	}

	tmpFile, err := os.CreateTemp(parentDir, ".nilgate-out-*")
	if err != nil {
		return outputWriteFailedError(err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := writeTempReportFile(tmpFile, data); err != nil {
		return outputWriteFailedError(err)
	}
	if info, err := os.Lstat(absTarget); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return unsafeOutputPathError("target changed to symlink or non-regular file before rename")
		}
	}
	if err := os.Rename(tmpPath, absTarget); err != nil {
		return outputWriteFailedError(err)
	}
	cleanup = false
	return nil
}

func writeTempReportFile(tmpFile *os.File, data []byte) error {
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	return tmpFile.Close()
}

func unsafeOutputPathError(detail string) error {
	return fmt.Errorf("%s: Refusing to write report to symlink or tracked repository source file (%s).", ErrCodeUnsafeOutputPath, detail)
}

func outputWriteFailedError(err error) error {
	return fmt.Errorf("%s: Failed to write report artifact to destination: %w", ErrCodeOutputWriteFailed, err)
}
