package infrastructure

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// ErrCodeSubtoolHashMismatch mã lỗi bảo mật bắt buộc khi xác minh SHA-256 hoặc tính toàn vẹn binary Squawk thất bại (BR-026, TC-027).
	ErrCodeSubtoolHashMismatch = "ERR_SUBTOOL_HASH_MISMATCH"
	// DefaultSquawkCacheRelDir đường dẫn bộ đệm mặc định chứa binary Squawk v2.75.0 đã ghim.
	DefaultSquawkCacheRelDir = ".bin/subtools/squawk/v2.75.0"

	maxSquawkBinaryBytes int64 = 128 << 20
)

// SquawkAsset mô tả tên tệp nhị phân và mã băm SHA-256 biên dịch cứng cho từng nền tảng.
type SquawkAsset struct {
	FileName string
	SHA256   string
}

var defaultPinnedSquawkAssets = map[string]SquawkAsset{
	"darwin/arm64":     {FileName: "squawk-darwin-arm64", SHA256: "7bf59e81ba20e523cf31bfad4cb2664fec300456bf9014b35cba6d49e5d5c5aa"},
	"darwin/amd64":     {FileName: "squawk-darwin-x64", SHA256: "d688d4940b29f08a138ffe5a133e781593d790c2b5f8f301865ddbcc4c90fc2f"},
	"linux/arm64":      {FileName: "squawk-linux-arm64", SHA256: "75deab7c0b2982f6806fdde1ba03d7505d06d5c906e34793d985177351d48b77"},
	"linux/amd64":      {FileName: "squawk-linux-x64", SHA256: "def514307e277cb4cd3a9de2c5c7b8eb1b600d02466afe45266b55737a2d6cc0"},
	"linux/arm64-musl": {FileName: "squawk-linux-musl-arm64", SHA256: "a41d3d0d4ef76ff2408e03723c90bdd2ee413f51f1103fc0ec2c1f59eee632c0"},
	"linux/amd64-musl": {FileName: "squawk-linux-musl-x64", SHA256: "52aca7f94616f2fee276d6815ed96d34f307e74227166a20ff3f7318d56369ca"},
	"windows/amd64":    {FileName: "squawk-windows-x64.exe", SHA256: "5fcc08221ea16a1cca8747c7b2f806898150f07588e680682f829711d85ea249"},
}

func resolveBinaryPath(cacheDir, workDir, goos, goarch string, assets map[string]SquawkAsset) (string, string, bool, error) {
	platform := goos + "/" + goarch
	primary, ok := assets[platform]
	if !ok {
		return "", "", false, fmt.Errorf("unsupported squawk platform: %s", platform)
	}
	dirs := resolveCandidateCacheDirs(cacheDir, workDir)
	for _, dir := range dirs {
		primaryPath := filepath.Join(dir, primary.FileName)
		if _, err := os.Lstat(primaryPath); err == nil {
			return primaryPath, primary.SHA256, true, nil
		} else if !os.IsNotExist(err) {
			return "", "", false, fmt.Errorf("%s: unable to inspect squawk binary", ErrCodeSubtoolHashMismatch)
		}
		if goos == "linux" {
			if musl, hasMusl := assets[platform+"-musl"]; hasMusl {
				muslPath := filepath.Join(dir, musl.FileName)
				if _, err := os.Lstat(muslPath); err == nil {
					return muslPath, musl.SHA256, true, nil
				} else if !os.IsNotExist(err) {
					return "", "", false, fmt.Errorf("%s: unable to inspect musl squawk binary", ErrCodeSubtoolHashMismatch)
				}
			}
		}
	}
	return "", "", false, nil
}

func resolveCandidateCacheDirs(cacheDir, workDir string) []string {
	if explicit := strings.TrimSpace(cacheDir); explicit != "" {
		return []string{explicit}
	}
	if envDir := strings.TrimSpace(os.Getenv("NILGATE_SUBTOOL_CACHE_DIR")); envDir != "" {
		return []string{envDir}
	}
	var out []string
	addUnique := func(d string) {
		clean := filepath.Clean(strings.TrimSpace(d))
		if clean == "" || clean == "." {
			return
		}
		for _, prev := range out {
			if prev == clean {
				return
			}
		}
		out = append(out, clean)
	}
	addAncestors := func(base string) {
		cur := filepath.Clean(strings.TrimSpace(base))
		for range 6 {
			if cur == "" || cur == "." {
				break
			}
			addUnique(filepath.Join(cur, filepath.FromSlash(DefaultSquawkCacheRelDir)))
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	if strings.TrimSpace(workDir) != "" {
		addAncestors(workDir)
	}
	if cwd, err := os.Getwd(); err == nil {
		addAncestors(cwd)
	}
	if exe, err := os.Executable(); err == nil {
		addAncestors(filepath.Dir(exe))
	}
	return out
}

func verifyBinaryIntegrity(binPath, expectedSHA string) error {
	info, err := os.Lstat(binPath)
	if err != nil {
		return fmt.Errorf("%s: failed to inspect squawk binary", ErrCodeSubtoolHashMismatch)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxSquawkBinaryBytes {
		return fmt.Errorf("%s: squawk binary failed file integrity guard", ErrCodeSubtoolHashMismatch)
	}
	root, err := os.OpenRoot(filepath.Dir(binPath))
	if err != nil {
		return fmt.Errorf("%s: failed to open squawk cache root", ErrCodeSubtoolHashMismatch)
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(binPath))
	if err != nil {
		return fmt.Errorf("%s: failed to open squawk binary", ErrCodeSubtoolHashMismatch)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxSquawkBinaryBytes+1))
	if err != nil || n <= 0 || n > maxSquawkBinaryBytes {
		return fmt.Errorf("%s: failed to hash squawk binary", ErrCodeSubtoolHashMismatch)
	}
	gotHex := strings.ToLower(hex.EncodeToString(h.Sum(nil)))
	wantHex := strings.ToLower(strings.TrimSpace(expectedSHA))
	if len(gotHex) != len(wantHex) || subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
		return fmt.Errorf("%s: squawk binary sha256 mismatch", ErrCodeSubtoolHashMismatch)
	}
	return nil
}

func validateSquawkInputPaths(files []SquawkInputFile) ([]string, error) {
	out := make([]string, len(files))
	for i, f := range files {
		raw := f.RelPath
		if raw == "" || strings.ContainsAny(raw, "\x00\\") || strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "-") {
			return nil, fmt.Errorf("invalid relative sql path for squawk runner")
		}
		cleaned := filepath.ToSlash(filepath.Clean(filepath.FromSlash(raw)))
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "-") {
			return nil, fmt.Errorf("unsafe relative sql path for squawk runner")
		}
		out[i] = cleaned
	}
	return out, nil
}

func validateExcludeRuleNames(rules []string) error {
	for _, rule := range rules {
		if rule == "" {
			return fmt.Errorf("empty squawk exclude rule name")
		}
		for i := 0; i < len(rule); i++ {
			ch := rule[i]
			if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
				return fmt.Errorf("invalid squawk exclude rule name")
			}
		}
	}
	return nil
}
