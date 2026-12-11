package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/nilgate/nilgate/internal/report"
	"go.yaml.in/yaml/v3"
)

// maxConfigBytes giới hạn kích thước đọc tối đa cho tệp cấu hình trong working tree (1 MiB).
const maxConfigBytes = 1 << 20

// detectWorkingTreeTamper đối chiếu tệp cấu hình trong working tree với chính sách khóa từ baseCommitSHA.
// Trả về ngôn ngữ hiển thị hợp lệ và TamperFinding (NG-CORE-POL-001) nếu phát hiện sai lệch chính sách.
func detectWorkingTreeTamper(workDir, explicitRel, basePath string, baseFound bool, baseRaw []byte, baseCfg Config) (string, *report.Finding) {
	workPath, workFound, unsafe := discoverWorkingTreeCandidate(workDir, explicitRel)

	if !baseFound && !workFound {
		return baseCfg.Lang, nil
	}
	if baseFound && !workFound {
		return baseCfg.Lang, newPolicyTamperFinding(basePath, "Policy configuration file was removed in working tree; enforcement policy remains locked to trusted base commit.")
	}
	if !baseFound && workFound {
		return baseCfg.Lang, newPolicyTamperFinding(workPath, "Policy configuration file was added in working tree without a trusted base policy; default advisory policy remains locked.")
	}
	if workPath != basePath {
		return baseCfg.Lang, newPolicyTamperFinding(workPath, "Policy configuration path changed in working tree; enforcement policy remains locked to trusted base commit.")
	}
	if unsafe {
		return baseCfg.Lang, newPolicyTamperFinding(basePath, "Policy configuration file in working tree is unsafe or exceeds size limits; enforcement policy remains locked to trusted base commit.")
	}

	workRaw, err := readWorkingTreeFileBounded(workDir, workPath)
	if err != nil {
		return baseCfg.Lang, newPolicyTamperFinding(basePath, "Policy configuration file in working tree could not be safely read; enforcement policy remains locked to trusted base commit.")
	}
	if bytes.Equal(baseRaw, workRaw) {
		return baseCfg.Lang, nil
	}
	workCfg, err := Parse(workRaw)
	if err != nil {
		return baseCfg.Lang, newPolicyTamperFinding(basePath, "Policy configuration file in working tree is invalid; enforcement policy remains locked to trusted base commit.")
	}
	if policyFieldsEqual(baseCfg, workCfg) {
		return workCfg.Lang, nil
	}
	return workCfg.Lang, newPolicyTamperFinding(basePath, "Policy configuration changes in working tree were ignored; enforcement policy remains locked to trusted base commit.")
}

func discoverWorkingTreeCandidate(workDir, explicitRel string) (string, bool, bool) {
	if explicitRel != "" {
		found, unsafe := inspectWorkingTreePath(workDir, explicitRel)
		if !found {
			return "", false, false
		}
		return explicitRel, true, unsafe
	}
	for _, candidate := range defaultConfigCandidates {
		found, unsafe := inspectWorkingTreePath(workDir, candidate)
		if found {
			return candidate, true, unsafe
		}
	}
	return "", false, false
}

// inspectWorkingTreePath chỉ gọi os.Lstat trên từng chặng tương đối bên trong workDir
// để chặn symlink ở thư mục cha, tệp không phải regular (FIFO/device) và tệp vượt maxConfigBytes.
func inspectWorkingTreePath(workDir, relPath string) (found bool, unsafe bool) {
	parts := strings.Split(relPath, "/")
	cur := workDir
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return false, false
			}
			return true, true
		}
		isLeaf := i == len(parts)-1
		if !isLeaf {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return true, true
			}
			continue
		}
		if info.IsDir() {
			return false, false
		}
		if !info.Mode().IsRegular() || info.Size() > maxConfigBytes {
			return true, true
		}
	}
	return true, false
}

func readWorkingTreeFileBounded(workDir, relPath string) ([]byte, error) {
	fullPath := filepath.Join(workDir, filepath.FromSlash(relPath))
	f, err := os.Open(fullPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxConfigBytes {
		return nil, errors.New("unsafe or oversized config file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigBytes {
		return nil, errors.New("config file exceeds maximum size")
	}
	return data, nil
}

func policyFieldsEqual(a, b Config) bool {
	if a.Version != b.Version || a.DefaultMode != b.DefaultMode || a.DiffScope != b.DiffScope {
		return false
	}
	if !rulesEqual(a.Rules, b.Rules) {
		return false
	}
	return groupsEqual(a.Groups, b.Groups)
}

func rulesEqual(a, b map[string]RulePolicy) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

func groupsEqual(a, b map[string]yaml.Node) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	ba, errA := canonicalGroupsJSON(a)
	bb, errB := canonicalGroupsJSON(b)
	if errA != nil || errB != nil {
		return false
	}
	return bytes.Equal(ba, bb)
}

func canonicalGroupsJSON(groups map[string]yaml.Node) ([]byte, error) {
	normalized := make(map[string]any, len(groups))
	for key, node := range groups {
		var decoded any
		if err := node.Decode(&decoded); err != nil {
			return nil, err
		}
		normalized[key] = normalizeYAMLValue(decoded)
	}
	return json.Marshal(normalized)
}

func normalizeYAMLValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, val := range typed {
			out[k] = normalizeYAMLValue(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(typed))
		for k, val := range typed {
			out[fmt.Sprint(k)] = normalizeYAMLValue(val)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, val := range typed {
			out[i] = normalizeYAMLValue(val)
		}
		return out
	default:
		return v
	}
}

func newPolicyTamperFinding(relPath, message string) *report.Finding {
	return &report.Finding{
		RuleID:      RulePolicyTamper,
		Group:       "core",
		Severity:    report.SeverityInfo,
		Mode:        string(ModeAdvisory),
		Location:    report.Location{File: relPath},
		Message:     message,
		SafeFixHint: "Revert working-tree policy modifications or apply policy updates through a reviewed change on the trusted base branch.",
		DocsURL:     PolicyTamperDocsURL,
	}
}
