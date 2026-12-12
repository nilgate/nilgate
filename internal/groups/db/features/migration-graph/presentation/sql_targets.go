package presentation

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/nilgate/nilgate/internal/pgparse"
	"github.com/nilgate/nilgate/internal/report"
)

const maxSQLTargetBytes = 16 << 20

var (
	errUnsafeSQLPath = errors.New("đường dẫn tệp SQL không an toàn")
	errSQLTooLarge   = errors.New("tệp SQL vượt giới hạn 16 MiB")
)

func scanSQLTargetSyntax(ctx context.Context, workDir, lang string, targets []string) ([]report.Finding, bool, []string) {
	if len(targets) == 0 {
		return nil, false, nil
	}
	root, err := os.OpenRoot(workDir)
	if err != nil {
		return nil, true, []string{formatSQLReadIncompleteReason(lang)}
	}
	defer func() { _ = root.Close() }()

	var findings []report.Finding
	var reasons []string
	incomplete := false

	for _, rel := range targets {
		if ctx != nil && ctx.Err() != nil {
			incomplete = true
			reasons = append(reasons, formatCanceledReason(lang))
			break
		}
		raw, readErr := readSafeSQLTarget(workDir, root, rel)
		if readErr != nil {
			incomplete = true
			reasons = append(reasons, formatSQLReadIncompleteReason(lang))
			continue
		}
		if _, parseErr := pgparse.ParseSQL(string(raw)); parseErr != nil {
			diag := pgparse.SanitizeParseError(rel, parseErr)
			if diag != nil {
				findings = append(findings, diag.ToFinding(lang))
				incomplete = true
				reasons = append(reasons, diag.IncompleteReason(lang))
			}
		}
	}
	return findings, incomplete, reasons
}

func readSafeSQLTarget(workDir string, root *os.Root, relPath string) ([]byte, error) {
	cleanRel, err := validateSQLRelPath(relPath)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(cleanRel, "/")
	cur := workDir
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, errUnsafeSQLPath
		}
		if i < len(parts)-1 && !info.IsDir() {
			return nil, errUnsafeSQLPath
		}
		if i == len(parts)-1 && !info.Mode().IsRegular() {
			return nil, errUnsafeSQLPath
		}
	}
	f, err := root.Open(cleanRel)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxSQLTargetBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(data) > maxSQLTargetBytes {
		return nil, errSQLTooLarge
	}
	return data, nil
}

func validateSQLRelPath(relPath string) (string, error) {
	if relPath == "" || strings.ContainsRune(relPath, 0) || strings.Contains(relPath, "\\") || strings.HasPrefix(relPath, "/") {
		return "", errUnsafeSQLPath
	}
	for _, seg := range strings.Split(relPath, "/") {
		if seg == ".." {
			return "", errUnsafeSQLPath
		}
	}
	cleaned := path.Clean(relPath)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", errUnsafeSQLPath
	}
	return cleaned, nil
}

func formatSQLReadIncompleteReason(lang string) string {
	if lang == "vi" {
		return fmt.Sprintf("%s: không thể đọc an toàn tệp SQL mục tiêu (symlink, vượt giới hạn dung lượng hoặc lỗi IO)", pgparse.RuleIDParseError)
	}
	return fmt.Sprintf("%s: unable to safely read target SQL file (symlink, size limit, or IO error)", pgparse.RuleIDParseError)
}

func formatCanceledReason(lang string) string {
	if lang == "vi" {
		return "quá trình quét cú pháp SQL bị hủy trước khi hoàn tất"
	}
	return "SQL syntax verification cancelled before completion"
}
