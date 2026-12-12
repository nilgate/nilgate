package engine

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nilgate/nilgate/internal/config"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/redact"
	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/suppression"
)

// maxSuppressionFileBytes giới hạn kích thước đọc tối đa cho tệp SQL khi kiểm tra miễn trừ (16 MiB).
const maxSuppressionFileBytes = 16 << 20

// normalizeRepoRelPath chuẩn hóa đường dẫn tệp về dạng tương đối an toàn bên trong workDir.
func normalizeRepoRelPath(workDir, rawFile string) (string, bool) {
	if rawFile == "" || strings.ContainsRune(rawFile, '\x00') {
		return "", false
	}
	candidate := rawFile
	if filepath.IsAbs(candidate) {
		rel, err := filepath.Rel(workDir, candidate)
		if err != nil {
			return "", false
		}
		candidate = rel
	}
	clean := filepath.ToSlash(filepath.Clean(candidate))
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", false
	}
	return clean, true
}

// readSafeWorkingTreeFile duyệt os.Lstat từng chặng tương đối trong workDir để chặn symlink,
// tệp không phải regular (FIFO/device) và giới hạn kích thước đọc bằng io.LimitReader.
func readSafeWorkingTreeFile(workDir, cleanRel string) ([]byte, bool) {
	parts := strings.Split(cleanRel, "/")
	cur := workDir
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return nil, false
		}
		if i < len(parts)-1 {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return nil, false
			}
			continue
		}
		if !info.Mode().IsRegular() || info.Size() > maxSuppressionFileBytes {
			return nil, false
		}
	}

	f, err := os.Open(cur)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()

	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxSuppressionFileBytes {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSuppressionFileBytes+1))
	if err != nil || len(data) > maxSuppressionFileBytes {
		return nil, false
	}
	return data, true
}

// getFileSuppressionAnalysis đọc an toàn tệp working tree, đối chiếu blob nhánh chuẩn và lưu cache theo cleanRel.
func getFileSuppressionAnalysis(rctx groupRunContext, rawFile string) (string, suppression.AnalyzeResult) {
	cleanRel, ok := normalizeRepoRelPath(rctx.workDir, rawFile)
	if !ok {
		return "", suppression.AnalyzeResult{}
	}
	if cached, exists := rctx.supCache[cleanRel]; exists {
		return cleanRel, cached
	}
	data, ok := readSafeWorkingTreeFile(rctx.workDir, cleanRel)
	if !ok {
		rctx.supCache[cleanRel] = suppression.AnalyzeResult{}
		return cleanRel, suppression.AnalyzeResult{}
	}

	var baseBytes []byte
	var hasBase bool
	if rctx.baseCommitSHA != "" {
		if raw, found, treeErr := config.ReadTreeBlob(rctx.workDir, rctx.baseCommitSHA, cleanRel); treeErr == nil && found {
			baseBytes, hasBase = raw, true
		}
	}

	res := suppression.AnalyzeSQL(suppression.AnalyzeOptions{
		SQLBytes:             data,
		FileRelPath:          cleanRel,
		BaseFileBytes:        baseBytes,
		HasBaseFile:          hasBase,
		RegisteredRules:      rctx.registeredRules,
		Scanner:              rctx.commentScanner,
		EvaluationTime:       rctx.now,
		PolicyLockedFromBase: rctx.baseCommitSHA != "",
		Lang:                 rctx.lang,
	})
	rctx.supCache[cleanRel] = res
	return cleanRel, res
}

// emitFileSuppressionsOnce xuất NG-CORE-SUP-001 và NewSuppressions đúng 1 lần cho mỗi tệp (khử trùng theo cleanRel).
func emitFileSuppressionsOnce(rctx groupRunContext, cleanRel string, analysis suppression.AnalyzeResult, rep *report.EvidenceReport, codes *[]int) {
	if cleanRel == "" || rctx.supInvalidEmitted[cleanRel] {
		return
	}
	rctx.supInvalidEmitted[cleanRel] = true
	for _, inv := range analysis.InvalidFindings {
		invMode := ClampRuleMode(inv.RuleID, rctx.cfg.EffectiveMode(inv.RuleID))
		if invMode == config.ModeOff {
			continue
		}
		inv.Mode = string(invMode)
		redactFinding(&inv, rctx.red)
		rep.Findings = append(rep.Findings, inv)
		if invMode == config.ModeBlocking {
			*codes = append(*codes, exitcode.Fail)
		}
	}
	for _, ns := range analysis.NewSuppressions {
		rep.NewSuppressions = append(rep.NewSuppressions, report.NewSuppression{
			RuleID:     redact.EncodeJSONText(rctx.red.Text(ns.RuleID)),
			Location:   report.Location{File: redact.EncodeJSONText(rctx.red.Text(ns.File)), StartLine: ns.Line},
			Reason:     redact.EncodeJSONText(rctx.red.Text(ns.Reason)),
			State:      string(ns.State),
			ApprovedBy: "",
		})
	}
}

// scanInScopeSQLSuppressions quét các tệp .sql thuộc phạm vi để phát NG-CORE-SUP-001 và NewSuppressions ngay cả khi plugin trả 0 findings.
func scanInScopeSQLSuppressions(rctx groupRunContext, rep *report.EvidenceReport, codes *[]int) {
	sqlFiles := collectInScopeSQLFiles(rctx.workDir, rctx.changedFiles)
	for _, rel := range sqlFiles {
		cleanRel, analysis := getFileSuppressionAnalysis(rctx, rel)
		emitFileSuppressionsOnce(rctx, cleanRel, analysis, rep, codes)
	}
}

func collectInScopeSQLFiles(workDir string, changedFiles map[string]bool) []string {
	if changedFiles != nil {
		out := make([]string, 0, len(changedFiles))
		for p := range changedFiles {
			if strings.HasSuffix(strings.ToLower(p), ".sql") {
				out = append(out, p)
			}
		}
		sort.Strings(out)
		return out
	}
	out := make([]string, 0)
	walkRegularSQLFiles(workDir, "", &out)
	sort.Strings(out)
	return out
}

// walkRegularSQLFiles duyệt tệp .sql thường trong workDir, bỏ qua .git, thư mục ẩn và mọi symlink.
func walkRegularSQLFiles(workDir, relDir string, out *[]string) {
	absDir := workDir
	if relDir != "" {
		absDir = filepath.Join(workDir, filepath.FromSlash(relDir))
	}
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		mode := entry.Type()
		if mode&os.ModeSymlink != 0 {
			continue
		}
		relPath := name
		if relDir != "" {
			relPath = relDir + "/" + name
		}
		if entry.IsDir() {
			walkRegularSQLFiles(workDir, relPath, out)
			continue
		}
		if mode.IsRegular() && strings.HasSuffix(strings.ToLower(name), ".sql") {
			*out = append(*out, relPath)
		}
	}
}
