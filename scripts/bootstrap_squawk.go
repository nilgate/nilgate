// Command bootstrap_squawk tải và xác minh SHA-256 cho công cụ phụ trợ Squawk v2.75.0 (SPEC-011, BR-026).
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	squawkVersion        = "v2.75.0"
	errCodeHashMismatch  = "ERR_SUBTOOL_HASH_MISMATCH"
	defaultSquawkBaseURL = "https://github.com/sbdchd/squawk/releases/download/" + squawkVersion
	defaultCacheRelDir   = ".bin/subtools/squawk/" + squawkVersion
	maxBinaryBytes       = 128 << 20
	downloadTimeout      = 3 * time.Minute
)

type squawkAsset struct {
	FileName string
	SHA256   string
}

var pinnedSquawkAssets = map[string]squawkAsset{
	"darwin/arm64":     {FileName: "squawk-darwin-arm64", SHA256: "7bf59e81ba20e523cf31bfad4cb2664fec300456bf9014b35cba6d49e5d5c5aa"},
	"darwin/amd64":     {FileName: "squawk-darwin-x64", SHA256: "d688d4940b29f08a138ffe5a133e781593d790c2b5f8f301865ddbcc4c90fc2f"},
	"linux/arm64":      {FileName: "squawk-linux-arm64", SHA256: "75deab7c0b2982f6806fdde1ba03d7505d06d5c906e34793d985177351d48b77"},
	"linux/amd64":      {FileName: "squawk-linux-x64", SHA256: "def514307e277cb4cd3a9de2c5c7b8eb1b600d02466afe45266b55737a2d6cc0"},
	"linux/arm64-musl": {FileName: "squawk-linux-musl-arm64", SHA256: "a41d3d0d4ef76ff2408e03723c90bdd2ee413f51f1103fc0ec2c1f59eee632c0"},
	"linux/amd64-musl": {FileName: "squawk-linux-musl-x64", SHA256: "52aca7f94616f2fee276d6815ed96d34f307e74227166a20ff3f7318d56369ca"},
	"windows/amd64":    {FileName: "squawk-windows-x64.exe", SHA256: "5fcc08221ea16a1cca8747c7b2f806898150f07588e680682f829711d85ea249"},
}

type bootstrapOptions struct {
	CacheDir string
	Platform string
	BaseURL  string
	Assets   map[string]squawkAsset
	Client   *http.Client
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "keygen" {
		os.Exit(runKeygenCLI(os.Args[2:], os.Stdout, os.Stderr))
	}
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	defaultCache := os.Getenv("NILGATE_SUBTOOL_CACHE_DIR")
	if strings.TrimSpace(defaultCache) == "" {
		defaultCache = defaultCacheRelDir
	}
	fs := flag.NewFlagSet("bootstrap_squawk", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cacheDir := fs.String("cache-dir", defaultCache, "Thư mục lưu bộ đệm nhị phân Squawk")
	platform := fs.String("platform", runtime.GOOS+"/"+runtime.GOARCH, "Nền tảng đích (vd darwin/arm64)")
	baseURL := fs.String("base-url", defaultSquawkBaseURL, "URL gốc tải gói phát hành Squawk")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	path, code, err := bootstrapSquawk(context.Background(), bootstrapOptions{
		CacheDir: *cacheDir,
		Platform: *platform,
		BaseURL:  *baseURL,
		Assets:   pinnedSquawkAssets,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bootstrap_squawk: %v\n", err)
		return code
	}
	_, _ = fmt.Fprintln(stdout, path)
	return 0
}

func bootstrapSquawk(ctx context.Context, opts bootstrapOptions) (string, int, error) {
	assets := opts.Assets
	if assets == nil {
		assets = pinnedSquawkAssets
	}
	asset, ok := assets[opts.Platform]
	if !ok {
		return "", 2, fmt.Errorf("nền tảng không được hỗ trợ cho Squawk %s: %q", squawkVersion, opts.Platform)
	}
	if err := validateBaseURL(opts.BaseURL); err != nil {
		return "", 2, err
	}
	if err := ensureSafeDir(opts.CacheDir); err != nil {
		return "", 2, err
	}
	targetPath := filepath.Join(opts.CacheDir, asset.FileName)
	cached, err := checkExistingBinary(targetPath, asset.SHA256)
	if err != nil {
		return "", 2, err
	}
	if cached {
		return targetPath, 0, nil
	}
	downloadURL := strings.TrimRight(opts.BaseURL, "/") + "/" + asset.FileName
	if err := downloadAndVerify(ctx, opts.Client, downloadURL, opts.CacheDir, targetPath, asset); err != nil {
		return "", 2, err
	}
	return targetPath, 0, nil
}

func checkExistingBinary(targetPath, expectedSHA string) (bool, error) {
	info, err := os.Lstat(targetPath)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("từ chối ghi hoặc đọc tệp đích là symlink: %s", targetPath)
	}
	if info.IsDir() {
		return false, fmt.Errorf("tệp đích là thư mục: %s", targetPath)
	}
	gotSHA, err := hashFileSHA256(targetPath)
	if err != nil {
		return false, err
	}
	if !strings.EqualFold(gotSHA, expectedSHA) {
		_ = os.Remove(targetPath)
		return false, fmt.Errorf("%s: tệp bộ đệm %s có sha256=%s, kỳ vọng %s (đã xóa tệp hỏng)", errCodeHashMismatch, targetPath, gotSHA, expectedSHA)
	}
	return true, nil
}

func downloadAndVerify(ctx context.Context, client *http.Client, rawURL, cacheDir, targetPath string, asset squawkAsset) error {
	if client == nil {
		client = &http.Client{Timeout: downloadTimeout, CheckRedirect: validateRedirect}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("tải Squawk thất bại: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("tải Squawk trả mã HTTP %d", resp.StatusCode)
	}
	tmpPath, gotSHA, err := writeTempAndHash(cacheDir, resp.Body)
	if err != nil {
		return err
	}
	if !strings.EqualFold(gotSHA, asset.SHA256) {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("%s: gói tải %s có sha256=%s, kỳ vọng %s", errCodeHashMismatch, asset.FileName, gotSHA, asset.SHA256)
	}
	return finalizeBinary(tmpPath, targetPath)
}

func finalizeBinary(tmpPath, targetPath string) error {
	if err := os.Chmod(tmpPath, 0o755); err != nil { // #nosec G302 -- tệp nhị phân thực thi Squawk cần quyền thực thi
		_ = os.Remove(tmpPath)
		return err
	}
	if err := verifyTargetNotSymlink(targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func writeTempAndHash(cacheDir string, body io.Reader) (string, string, error) {
	tmpFile, err := os.CreateTemp(cacheDir, ".squawk-*.tmp")
	if err != nil {
		return "", "", err
	}
	tmpPath := tmpFile.Name()
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), io.LimitReader(body, maxBinaryBytes+1))
	closeErr := tmpFile.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return "", "", copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return "", "", closeErr
	}
	if written > maxBinaryBytes {
		_ = os.Remove(tmpPath)
		return "", "", fmt.Errorf("kích thước gói tải vượt trần %d byte", maxBinaryBytes)
	}
	return tmpPath, hex.EncodeToString(hasher.Sum(nil)), nil
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- đường dẫn đã kiểm soát trong cacheDir và chặn symlink
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
