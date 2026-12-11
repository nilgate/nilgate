package config

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/nilgate/nilgate/internal/report"
)

// maxConfigBytes giới hạn kích thước đọc tối đa cho tệp cấu hình trong working tree (1 MiB).
const maxConfigBytes = 1 << 20

type bilingualCopy struct {
	en string
	vi string
}

var tamperSafeFixHint = bilingualCopy{
	en: "Revert working-tree policy modifications or apply policy updates through a reviewed change on the trusted base branch.",
	vi: "Hoàn tác thay đổi tệp cấu hình trong thư mục làm việc hoặc cập nhật chính sách thông qua thay đổi được phê duyệt trên nhánh chuẩn tin cậy.",
}

var tamperMessageCatalog = map[string]bilingualCopy{
	"removed": {
		en: "Policy configuration file was removed in working tree; enforcement policy remains locked to trusted base commit.",
		vi: "Tệp cấu hình chính sách đã bị xóa trong thư mục làm việc; chính sách cưỡng chế vẫn bị khóa theo commit nhánh chuẩn tin cậy.",
	},
	"added": {
		en: "Policy configuration file was added in working tree without a trusted base policy; default advisory policy remains locked.",
		vi: "Tệp cấu hình chính sách được thêm mới trong thư mục làm việc khi nhánh chuẩn chưa có cấu hình; chính sách mặc định advisory vẫn được khóa.",
	},
	"pathChanged": {
		en: "Policy configuration path changed in working tree; enforcement policy remains locked to trusted base commit.",
		vi: "Đường dẫn tệp cấu hình chính sách đã thay đổi trong thư mục làm việc; chính sách cưỡng chế vẫn bị khóa theo commit nhánh chuẩn tin cậy.",
	},
	"unsafe": {
		en: "Policy configuration file in working tree is unsafe or exceeds size limits; enforcement policy remains locked to trusted base commit.",
		vi: "Tệp cấu hình trong thư mục làm việc không an toàn hoặc vượt giới hạn dung lượng; chính sách cưỡng chế vẫn bị khóa theo commit nhánh chuẩn tin cậy.",
	},
	"unreadable": {
		en: "Policy configuration file in working tree could not be safely read; enforcement policy remains locked to trusted base commit.",
		vi: "Không thể đọc an toàn tệp cấu hình trong thư mục làm việc; chính sách cưỡng chế vẫn bị khóa theo commit nhánh chuẩn tin cậy.",
	},
	"invalid": {
		en: "Policy configuration file in working tree is invalid; enforcement policy remains locked to trusted base commit.",
		vi: "Tệp cấu hình trong thư mục làm việc không hợp lệ; chính sách cưỡng chế vẫn bị khóa theo commit nhánh chuẩn tin cậy.",
	},
	"modified": {
		en: "Policy configuration changes in working tree were ignored; enforcement policy remains locked to trusted base commit.",
		vi: "Các thay đổi chính sách trong thư mục làm việc đã bị bỏ qua; chính sách cưỡng chế vẫn bị khóa theo commit nhánh chuẩn tin cậy.",
	},
}

// detectWorkingTreeTamper đối chiếu tệp cấu hình trong working tree với chính sách khóa từ baseCommitSHA.
// Trả về ngôn ngữ hiển thị hợp lệ và TamperFinding (NG-CORE-POL-001) nếu phát hiện sai lệch chính sách.
func detectWorkingTreeTamper(workDir, explicitRel, basePath string, baseFound bool, baseRaw []byte, baseCfg Config) (string, *report.Finding) {
	workPath, workFound, unsafe := discoverWorkingTreeCandidate(workDir, explicitRel)

	if !baseFound && !workFound {
		return baseCfg.Lang, nil
	}
	if baseFound && !workFound {
		return baseCfg.Lang, newPolicyTamperFinding(basePath, "removed", baseCfg.Lang)
	}
	if !baseFound && workFound {
		return baseCfg.Lang, newPolicyTamperFinding(workPath, "added", baseCfg.Lang)
	}
	if workPath != basePath {
		return baseCfg.Lang, newPolicyTamperFinding(workPath, "pathChanged", baseCfg.Lang)
	}
	if unsafe {
		return baseCfg.Lang, newPolicyTamperFinding(basePath, "unsafe", baseCfg.Lang)
	}

	workRaw, err := readWorkingTreeFileBounded(workDir, workPath)
	if err != nil {
		return baseCfg.Lang, newPolicyTamperFinding(basePath, "unreadable", baseCfg.Lang)
	}
	if bytes.Equal(baseRaw, workRaw) {
		return baseCfg.Lang, nil
	}
	workCfg, err := Parse(workRaw)
	if err != nil {
		return baseCfg.Lang, newPolicyTamperFinding(basePath, "invalid", baseCfg.Lang)
	}
	if policyFieldsEqual(baseCfg, workCfg) {
		return workCfg.Lang, nil
	}
	return workCfg.Lang, newPolicyTamperFinding(basePath, "modified", workCfg.Lang)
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
	defer func() { _ = f.Close() }()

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
	return a.PolicyDigest() == b.PolicyDigest()
}

func newPolicyTamperFinding(relPath, reasonKey, lang string) *report.Finding {
	msgCopy := tamperMessageCatalog[reasonKey]
	return &report.Finding{
		RuleID:      RulePolicyTamper,
		Group:       "core",
		Severity:    report.SeverityInfo,
		Mode:        string(ModeAdvisory),
		Location:    report.Location{File: relPath},
		Message:     pickLocalizedText(msgCopy, lang),
		SafeFixHint: pickLocalizedText(tamperSafeFixHint, lang),
		DocsURL:     PolicyTamperDocsURL,
	}
}

// LocalizePolicyTamperFinding chuyển đổi Message và SafeFixHint của NG-CORE-POL-001 theo ngôn ngữ en|vi.
func LocalizePolicyTamperFinding(f *report.Finding, lang string) {
	if f == nil || f.RuleID != RulePolicyTamper {
		return
	}
	for _, msgCopy := range tamperMessageCatalog {
		if f.Message == msgCopy.en || f.Message == msgCopy.vi {
			f.Message = pickLocalizedText(msgCopy, lang)
			break
		}
	}
	f.SafeFixHint = pickLocalizedText(tamperSafeFixHint, lang)
}

func pickLocalizedText(c bilingualCopy, lang string) string {
	if strings.EqualFold(lang, "vi") {
		return c.vi
	}
	return c.en
}
