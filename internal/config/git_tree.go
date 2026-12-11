package config

import (
	"bytes"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	// ErrPolicyBaseUnresolvable là mã lỗi chuẩn khi không phân giải được commit nhánh chuẩn tin cậy.
	ErrPolicyBaseUnresolvable = "ERR_POLICY_BASE_UNRESOLVABLE"
	// ErrConfigSchemaInvalid là mã lỗi chuẩn khi tệp cấu hình hoặc đường dẫn không hợp lệ.
	ErrConfigSchemaInvalid = "ERR_CONFIG_SCHEMA_INVALID"
	// ErrCodeClockOverrideForbidden là mã lỗi chuẩn khi truyền cờ ghi đè đồng hồ kèm chính sách khóa từ nhánh chuẩn.
	ErrCodeClockOverrideForbidden = "ERR_CLOCK_OVERRIDE_FORBIDDEN"
	// RulePolicyTamper là mã quy tắc thông tin khi phát hiện PR sửa/xóa/thêm tệp cấu hình.
	RulePolicyTamper = "NG-CORE-POL-001"
	// PolicyTamperDocsURL là đường dẫn tài liệu chuẩn của quy tắc NG-CORE-POL-001.
	PolicyTamperDocsURL = "https://nilgate.ap.vn/docs/rules/ng-core-pol-001"
)

var defaultConfigCandidates = []string{
	"nilgate.yaml",
	".nilgate.yaml",
	"nilgate.yml",
	".nilgate.yml",
}

// ResolveCommitSHA phân giải tham chiếu Git thành mã SHA commit tuyệt đối và chống option injection.
func ResolveCommitSHA(workDir, ref string) (string, error) {
	if !isSafeGitRef(ref) {
		return "", unresolvableBaseError()
	}
	cmd := exec.Command("git", "-C", workDir, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", unresolvableBaseError()
	}
	sha := strings.TrimSpace(out.String())
	if !isValidHexSHA(sha) {
		return "", unresolvableBaseError()
	}
	return sha, nil
}

func isSafeGitRef(ref string) bool {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.TrimSpace(ref) != ref {
		return false
	}
	return !strings.ContainsAny(ref, " \t\r\n\x00")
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

func unresolvableBaseError() error {
	return fmt.Errorf("%s: Trusted policy base git revision could not be verified (ensure full git history is fetched).", ErrPolicyBaseUnresolvable)
}

func sanitizeRepoRelativePath(rawPath string) (string, error) {
	if rawPath == "" || strings.ContainsRune(rawPath, '\x00') {
		return "", invalidConfigPathError()
	}
	if filepath.IsAbs(rawPath) || strings.HasPrefix(rawPath, "/") || strings.HasPrefix(rawPath, "\\") {
		return "", invalidConfigPathError()
	}
	if len(rawPath) >= 2 && rawPath[1] == ':' {
		return "", invalidConfigPathError()
	}
	clean := filepath.ToSlash(filepath.Clean(rawPath))
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", invalidConfigPathError()
	}
	return clean, nil
}

func invalidConfigPathError() error {
	return fmt.Errorf("%s: Configuration file does not match GatePolicy schema: path must be repository-relative.", ErrConfigSchemaInvalid)
}

// discoverConfigInGitTree dò và đọc tệp cấu hình blob thường trực tiếp trên cây Git của baseSHA.
func discoverConfigInGitTree(workDir, baseSHA, explicitRel string) (string, []byte, bool, error) {
	if explicitRel != "" {
		raw, found, err := readRegularBlobFromGitTree(workDir, baseSHA, explicitRel, true)
		if err != nil || !found {
			return "", nil, false, err
		}
		return explicitRel, raw, true, nil
	}
	for _, candidate := range defaultConfigCandidates {
		raw, found, err := readRegularBlobFromGitTree(workDir, baseSHA, candidate, false)
		if err != nil {
			return "", nil, false, err
		}
		if found {
			return candidate, raw, true, nil
		}
	}
	return "", nil, false, nil
}

type gitTreeEntry struct {
	mode    string
	objType string
	oid     string
	path    string
}

func lsTreeEntry(workDir, baseSHA, relPath string) (gitTreeEntry, bool, error) {
	lsCmd := exec.Command("git", "-C", workDir, "--literal-pathspecs", "ls-tree", "-z", baseSHA, "--", relPath)
	var lsOut bytes.Buffer
	lsCmd.Stdout = &lsOut
	if err := lsCmd.Run(); err != nil {
		return gitTreeEntry{}, false, unresolvableBaseError()
	}
	rawEntry := bytes.TrimSuffix(lsOut.Bytes(), []byte{0})
	if len(rawEntry) == 0 {
		return gitTreeEntry{}, false, nil
	}
	if idx := bytes.IndexByte(rawEntry, 0); idx >= 0 {
		rawEntry = rawEntry[:idx]
	}
	meta, entryPath, ok := strings.Cut(string(rawEntry), "\t")
	if !ok || entryPath != relPath {
		return gitTreeEntry{}, false, nil
	}
	fields := strings.Fields(meta)
	if len(fields) != 3 {
		return gitTreeEntry{}, false, unresolvableBaseError()
	}
	return gitTreeEntry{mode: fields[0], objType: fields[1], oid: fields[2], path: entryPath}, true, nil
}

// checkGitTreeParentDirs kiểm tra từng tiền tố thư mục cha trên baseSHA để chặn symlink thư mục cha.
func checkGitTreeParentDirs(workDir, baseSHA, relPath string) error {
	parts := strings.Split(relPath, "/")
	for i := 0; i < len(parts)-1; i++ {
		prefix := strings.Join(parts[:i+1], "/")
		entry, found, err := lsTreeEntry(workDir, baseSHA, prefix)
		if err != nil {
			return err
		}
		if !found {
			return nil
		}
		if entry.objType != "tree" || entry.mode != "040000" {
			return fmt.Errorf("%s: Configuration file does not match GatePolicy schema: git parent entry is not a directory.", ErrConfigSchemaInvalid)
		}
	}
	return nil
}

// readRegularBlobFromGitTree chỉ chấp nhận tệp thường (100644/100755 blob), từ chối symlink và thư mục.
func readRegularBlobFromGitTree(workDir, baseSHA, relPath string, strictNonRegular bool) ([]byte, bool, error) {
	entry, found, err := lsTreeEntry(workDir, baseSHA, relPath)
	if err != nil {
		return nil, false, err
	}
	if !found {
		if strictNonRegular && strings.Contains(relPath, "/") {
			if err := checkGitTreeParentDirs(workDir, baseSHA, relPath); err != nil {
				return nil, false, err
			}
		}
		return nil, false, nil
	}
	if entry.objType != "blob" || (entry.mode != "100644" && entry.mode != "100755") {
		if strictNonRegular {
			return nil, false, fmt.Errorf("%s: Configuration file does not match GatePolicy schema: git entry must be a regular file.", ErrConfigSchemaInvalid)
		}
		return nil, false, nil
	}
	if !isValidHexSHA(entry.oid) {
		return nil, false, unresolvableBaseError()
	}

	catCmd := exec.Command("git", "-C", workDir, "cat-file", "blob", entry.oid)
	var blob bytes.Buffer
	catCmd.Stdout = &blob
	if err := catCmd.Run(); err != nil {
		return nil, false, unresolvableBaseError()
	}
	return blob.Bytes(), true, nil
}

// loadTrustedBase phân giải baseCommitSHA, đọc chính sách trực tiếp từ cây Git chuẩn rồi kiểm tra giả mạo.
func loadTrustedBase(workDir, explicitPath, trustedBaseRef string) (*LoadedConfig, error) {
	var explicitRel string
	if explicitPath != "" {
		clean, err := sanitizeRepoRelativePath(explicitPath)
		if err != nil {
			return nil, err
		}
		explicitRel = clean
	}

	baseSHA, err := ResolveCommitSHA(workDir, trustedBaseRef)
	if err != nil {
		return nil, err
	}

	basePath, baseRaw, baseFound, err := discoverConfigInGitTree(workDir, baseSHA, explicitRel)
	if err != nil {
		return nil, err
	}

	baseCfg := Default()
	if baseFound {
		parsed, err := Parse(baseRaw)
		if err != nil {
			return nil, fmt.Errorf("%s: Configuration file does not match GatePolicy schema on base commit (%s)", ErrConfigSchemaInvalid, basePath)
		}
		baseCfg = parsed
	}

	lang, tamper := detectWorkingTreeTamper(workDir, explicitRel, basePath, baseFound, baseRaw, baseCfg)
	lockedCfg := baseCfg
	lockedCfg.Lang = lang

	return &LoadedConfig{
		Config:        lockedCfg,
		ConfigPath:    basePath,
		BaseCommitSHA: baseSHA,
		PolicyDigest:  lockedCfg.PolicyDigest(),
		PolicySource:  "git:" + baseSHA,
		TamperFinding: tamper,
	}, nil
}
