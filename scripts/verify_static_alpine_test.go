package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type goreleaserConfig struct {
	Version int `yaml:"version"`
	Before  struct {
		Hooks []string `yaml:"hooks"`
	} `yaml:"before"`
	Builds []struct {
		ID           string   `yaml:"id"`
		Main         string   `yaml:"main"`
		Env          []string `yaml:"env"`
		Flags        []string `yaml:"flags"`
		Ldflags      []string `yaml:"ldflags"`
		ModTimestamp string   `yaml:"mod_timestamp"`
		GOOS         []string `yaml:"goos"`
		GOARCH       []string `yaml:"goarch"`
		Ignore       []struct {
			GOOS   string `yaml:"goos"`
			GOARCH string `yaml:"goarch"`
		} `yaml:"ignore"`
	} `yaml:"builds"`
	Checksum struct {
		NameTemplate string `yaml:"name_template"`
		Algorithm    string `yaml:"algorithm"`
	} `yaml:"checksum"`
	Signs []struct {
		ID string `yaml:"id"`
	} `yaml:"signs"`
}

func TestGoreleaserAndStaticAlpineContract(t *testing.T) {
	repoRoot := filepath.Clean("..")

	t.Run("E1-S3-T5: .goreleaser.yaml cấu hình biên dịch tĩnh 5/5 nền tảng không hook go mod tidy", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, ".goreleaser.yaml"))
		if err != nil {
			t.Fatalf("đọc .goreleaser.yaml: %v", err)
		}
		var cfg goreleaserConfig
		if err := yaml.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("parse YAML .goreleaser.yaml: %v", err)
		}
		assertGoreleaserStaticBuildSpec(t, cfg)
	})

	t.Run("E1-S3-T5: scripts/verify_static_alpine.sh có quyền +x, hợp lệ bash -n và đủ cờ cô lập Alpine", func(t *testing.T) {
		scriptPath := filepath.Join(repoRoot, "scripts", "verify_static_alpine.sh")
		info, err := os.Stat(scriptPath)
		if err != nil {
			t.Fatalf("thiếu scripts/verify_static_alpine.sh: %v", err)
		}
		if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
			t.Fatalf("scripts/verify_static_alpine.sh phải có quyền thực thi (+x), mode=%v", info.Mode())
		}
		if out, err := exec.Command("bash", "-n", scriptPath).CombinedOutput(); err != nil {
			t.Fatalf("bash -n thất bại: %v\n%s", err, string(out))
		}
		textBytes, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatalf("đọc verify_static_alpine.sh: %v", err)
		}
		text := string(textBytes)
		for _, req := range []string{
			"set -euo pipefail",
			"CGO_ENABLED=0",
			"-buildvcs=false",
			"4718592",
			"--network=none",
			"--read-only",
			"--cap-drop=ALL",
			"--memory=512m",
			"NG-DB-DRZ-001",
			"Maximum resident set size",
		} {
			if !strings.Contains(text, req) {
				t.Fatalf("scripts/verify_static_alpine.sh thiếu chuỗi bắt buộc %q", req)
			}
		}
	})
}

func assertGoreleaserStaticBuildSpec(t *testing.T, cfg goreleaserConfig) {
	t.Helper()
	if cfg.Version != 2 || len(cfg.Builds) == 0 {
		t.Fatalf("cần GoReleaser version 2 và tối thiểu 1 build, nhận version=%d builds=%d", cfg.Version, len(cfg.Builds))
	}
	for _, hook := range cfg.Before.Hooks {
		if strings.Contains(hook, "go mod tidy") {
			t.Fatalf("before.hooks không được gọi hook làm biến đổi go.mod: %q", hook)
		}
	}
	b := cfg.Builds[0]
	for _, req := range []string{"-trimpath", "-buildvcs=false"} {
		if !slices.Contains(b.Flags, req) {
			t.Fatalf("builds[0].flags thiếu cờ %s: %v", req, b.Flags)
		}
	}
	if !slices.Contains(b.Env, "CGO_ENABLED=0") || !slices.Contains(b.Ldflags, "-s -w") || b.ModTimestamp == "" {
		t.Fatalf("builds[0] thiếu CGO_ENABLED=0, -s -w hoặc mod_timestamp: env=%v ldflags=%v mod=%q", b.Env, b.Ldflags, b.ModTimestamp)
	}
	if len(b.GOOS) != 3 || len(b.GOARCH) != 2 || len(b.Ignore) == 0 {
		t.Fatalf("builds[0] phải cấu hình đúng 5 đích chuẩn (linux/darwin amd64/arm64 + windows/amd64)")
	}
	if cfg.Checksum.NameTemplate != "checksums.txt" || cfg.Checksum.Algorithm != "sha256" {
		t.Fatalf("checksum phải dùng checksums.txt + sha256, nhận %+v", cfg.Checksum)
	}
	hasCosign := false
	for _, s := range cfg.Signs {
		if s.ID == "cosign-keyless" {
			hasCosign = true
		}
	}
	if !hasCosign {
		t.Fatal("thiếu cấu hình chữ ký cosign-keyless trong .goreleaser.yaml")
	}
}

func TestVerifyStaticAlpineEndToEnd(t *testing.T) {
	if os.Getenv("DLATCH_RUN_ALPINE_STATIC_TEST") != "1" {
		t.Skip("bỏ qua kiểm thử Alpine tĩnh đầu-cuối (đặt DLATCH_RUN_ALPINE_STATIC_TEST=1 để chạy)")
	}
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("lấy đường dẫn gốc kho: %v", err)
	}
	cmd := exec.Command("bash", filepath.Join(repoRoot, "scripts", "verify_static_alpine.sh"))
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("verify_static_alpine.sh thất bại: %v\n%s", err, string(out))
	}
	body := string(out)
	t.Log("\n" + body)
	for _, want := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64"} {
		if !strings.Contains(body, want) {
			t.Fatalf("thiếu báo cáo build nền tảng %s:\n%s", want, body)
		}
	}
	if os.Getenv("SKIP_ALPINE_DOCKER") != "1" {
		for _, want := range []string{"NG-DB-DRZ-001", "Peak RSS:"} {
			if !strings.Contains(body, want) {
				t.Fatalf("thiếu bằng chứng chạy Alpine %q:\n%s", want, body)
			}
		}
	}
}
