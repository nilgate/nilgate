package infrastructure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	defaultSquawkTimeout  = 15 * time.Second
	maxSquawkOutputBytes  = 16 << 20
	emptySquawkConfigName = ".nilgate-empty-squawk.toml"
)

// SquawkInputFile chứa đường dẫn tương đối an toàn và nội dung SQL đã tẩy chỉ thị ngoại lai.
type SquawkInputFile struct {
	RelPath      string
	SanitizedSQL []byte
}

// RunRequest cấu hình một lượt gọi tiến trình phụ Squawk cô lập cho một hoặc nhiều tệp SQL.
type RunRequest struct {
	WorkDir      string
	CacheDir     string
	Timeout      time.Duration
	Files        []SquawkInputFile
	ExcludeRules []string
}

// RunResult kết quả thô từ tiến trình phụ Squawk sau khi xác minh SHA-256 và chạy cô lập.
type RunResult struct {
	RawJSON       []byte
	MissingBinary bool
	TimedOut      bool
	ExitCode      int
}

// Runner quản lý xác minh SHA-256 cứng và thực thi tiến trình con Squawk cô lập môi trường.
type Runner struct {
	goos   string
	goarch string
	assets map[string]SquawkAsset
}

// NewRunner khởi tạo trình gọi Squawk mặc định cho nền tảng hiện hành.
func NewRunner() *Runner {
	return &Runner{goos: runtime.GOOS, goarch: runtime.GOARCH, assets: defaultPinnedSquawkAssets}
}

// Run xác minh tính toàn vẹn binary Squawk và chạy phân tích JSON cô lập trong thư mục tạm 0700.
func (r *Runner) Run(ctx context.Context, req RunRequest) (RunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return RunResult{}, err
	}
	if len(req.Files) == 0 {
		return RunResult{RawJSON: []byte("[]")}, nil
	}
	cleanPaths, err := validateSquawkInputPaths(req.Files)
	if err != nil {
		return RunResult{}, err
	}
	if err := validateExcludeRuleNames(req.ExcludeRules); err != nil {
		return RunResult{}, err
	}

	goos, goarch, assets := r.effectiveConfig()
	binPath, expectedSHA, found, err := resolveBinaryPath(req.CacheDir, req.WorkDir, goos, goarch, assets)
	if err != nil {
		return RunResult{}, err
	}
	if !found {
		return RunResult{MissingBinary: true}, nil
	}
	if err := verifyBinaryIntegrity(binPath, expectedSHA); err != nil {
		return RunResult{}, err
	}
	return executeIsolatedSquawk(ctx, binPath, goos, req, cleanPaths)
}

func (r *Runner) effectiveConfig() (string, string, map[string]SquawkAsset) {
	goos, goarch, assets := r.goos, r.goarch, r.assets
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	if assets == nil {
		assets = defaultPinnedSquawkAssets
	}
	return goos, goarch, assets
}

func executeIsolatedSquawk(ctx context.Context, binPath, goos string, req RunRequest, cleanPaths []string) (RunResult, error) {
	tmpDir, err := os.MkdirTemp("", "nilgate-sqk-*")
	if err != nil {
		return RunResult{}, fmt.Errorf("failed to create isolated temp dir")
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	if err := stageFilesInTempRoot(tmpDir, req.Files, cleanPaths); err != nil {
		return RunResult{}, err
	}

	args := []string{"check", "--config", emptySquawkConfigName, "--reporter", "json"}
	if len(req.ExcludeRules) > 0 {
		args = append(args, "--exclude="+strings.Join(req.ExcludeRules, ","))
	}
	args = append(args, cleanPaths...)

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultSquawkTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binPath, args...)
	cmd.Dir = tmpDir
	cmd.Env = minimalChildEnv(goos)
	stdout := &limitedBuffer{limit: maxSquawkOutputBytes}
	stderr := &limitedBuffer{limit: maxSquawkOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	runErr := cmd.Run()
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		return RunResult{TimedOut: true}, nil
	}
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return RunResult{}, fmt.Errorf("squawk subprocess failed to launch")
		}
	}
	trimmed := bytes.TrimSpace(stdout.Bytes())
	if (exitCode == 0 || exitCode == 1) && len(trimmed) > 0 && trimmed[0] == '[' && json.Valid(trimmed) {
		return RunResult{RawJSON: trimmed, ExitCode: exitCode}, nil
	}
	return RunResult{ExitCode: exitCode}, fmt.Errorf("squawk subprocess returned invalid result (exit=%d)", exitCode)
}

func stageFilesInTempRoot(tmpDir string, files []SquawkInputFile, cleanPaths []string) error {
	root, err := os.OpenRoot(tmpDir)
	if err != nil {
		return fmt.Errorf("failed to open temp staging root")
	}
	defer func() { _ = root.Close() }()

	if err := writeFileInRoot(root, emptySquawkConfigName, []byte("")); err != nil {
		return fmt.Errorf("failed to stage isolated squawk config")
	}
	for i, f := range files {
		if err := writeFileInRoot(root, cleanPaths[i], f.SanitizedSQL); err != nil {
			return fmt.Errorf("failed to stage sql input file")
		}
	}
	return nil
}

func writeFileInRoot(root *os.Root, relSlash string, data []byte) error {
	dir := path.Dir(relSlash)
	if dir != "." && dir != "" {
		cur := ""
		for _, seg := range strings.Split(dir, "/") {
			if cur == "" {
				cur = seg
			} else {
				cur += "/" + seg
			}
			_ = root.Mkdir(filepath.FromSlash(cur), 0o700)
		}
	}
	f, err := root.OpenFile(filepath.FromSlash(relSlash), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func minimalChildEnv(goos string) []string {
	env := []string{"LC_ALL=C"}
	if goos == "windows" {
		if sr := os.Getenv("SYSTEMROOT"); sr != "" {
			env = append(env, "SYSTEMROOT="+sr)
		}
	}
	return env
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (lb *limitedBuffer) Write(p []byte) (int, error) {
	rem := lb.limit - lb.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = lb.buf.Write(p[:rem])
		} else {
			_, _ = lb.buf.Write(p)
		}
	}
	return len(p), nil
}

func (lb *limitedBuffer) Bytes() []byte { return lb.buf.Bytes() }
