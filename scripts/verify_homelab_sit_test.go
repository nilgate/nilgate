package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/redact"
	"go.yaml.in/yaml/v3"
)

type homelabComposeDoc struct {
	Services map[string]homelabComposeService `yaml:"services"`
	Networks map[string]homelabComposeNetwork `yaml:"networks"`
}

type homelabComposeService struct {
	Image       string            `yaml:"image"`
	Build       any               `yaml:"build"`
	Ports       []string          `yaml:"ports"`
	Restart     string            `yaml:"restart"`
	User        string            `yaml:"user"`
	ReadOnly    bool              `yaml:"read_only"`
	Tmpfs       []string          `yaml:"tmpfs"`
	SecurityOpt []string          `yaml:"security_opt"`
	CapDrop     []string          `yaml:"cap_drop"`
	MemLimit    string            `yaml:"mem_limit"`
	CPUs        float64           `yaml:"cpus"`
	Environment map[string]string `yaml:"environment"`
	Networks    []string          `yaml:"networks"`
}

type homelabComposeNetwork struct {
	External bool   `yaml:"external"`
	Name     string `yaml:"name"`
}

func TestHomelabSITComposeContract(t *testing.T) {
	repoRoot := filepath.Clean("..")
	t.Run("deploy/homelab/compose.sit.tmpl.yml đủ 2 service oneshot exact digest, rào chắn container và 0 secret", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "homelab", "compose.sit.tmpl.yml"))
		if err != nil {
			t.Fatalf("không đọc được deploy/homelab/compose.sit.tmpl.yml: %v", err)
		}
		text := string(raw)
		if strings.Contains(text, "docker.sock") {
			t.Fatalf("compose.sit.tmpl.yml cấm mount docker.sock")
		}
		var doc homelabComposeDoc
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("YAML compose.sit.tmpl.yml không hợp lệ: %v", err)
		}
		assertHomelabSITServices(t, doc)
		assertHomelabNoSecrets(t, text)
	})

	t.Run("deploy/homelab/verify_digest.sh dùng bash strict mode, không eval và có quyền thực thi POSIX", func(t *testing.T) {
		scriptPath := filepath.Join(repoRoot, "deploy", "homelab", "verify_digest.sh")
		raw, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatalf("không đọc được deploy/homelab/verify_digest.sh: %v", err)
		}
		text := string(raw)
		if !strings.Contains(text, "set -euo pipefail") {
			t.Fatalf("verify_digest.sh phải bật set -euo pipefail")
		}
		if strings.Contains(text, "eval ") || strings.Contains(text, "sh -c") || strings.Contains(text, "--skip-docker-inspect") {
			t.Fatalf("verify_digest.sh cấm dùng eval, sh -c hoặc cờ backdoor --skip-docker-inspect")
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(scriptPath)
			if err != nil || info.Mode().Perm()&0o100 == 0 {
				t.Fatalf("verify_digest.sh phải có quyền thực thi: err=%v mode=%o", err, info.Mode().Perm())
			}
		}
	})
}

func assertHomelabSITServices(t *testing.T, doc homelabComposeDoc) {
	t.Helper()
	if len(doc.Services) != 2 {
		t.Fatalf("phải khai báo đúng 2 service oneshot SIT, nhận %d", len(doc.Services))
	}
	wantImage := "ghcr.io/${DLATCH_IMAGE_OWNER:-trinhquocthinh}/nilgate@sha256:${DLATCH_IMAGE_DIGEST:?DLATCH_IMAGE_DIGEST is required}"
	for _, name := range []string{"dlatch-sit-catalog-job", "dlatch-sit-subset-job"} {
		svc, ok := doc.Services[name]
		if !ok {
			t.Fatalf("thiếu service %s trong compose.sit.tmpl.yml", name)
		}
		if svc.Image != wantImage || svc.Build != nil || len(svc.Ports) != 0 {
			t.Fatalf("service %s sai image/build/ports: image=%q build=%v ports=%v", name, svc.Image, svc.Build, svc.Ports)
		}
		if svc.Restart != "no" || svc.User != "10001:10001" || !svc.ReadOnly {
			t.Fatalf("service %s thiếu restart=no/user=10001:10001/read_only=true", name)
		}
		if !slices.Contains(svc.SecurityOpt, "no-new-privileges:true") || !slices.Contains(svc.CapDrop, "ALL") {
			t.Fatalf("service %s thiếu no-new-privileges:true hoặc cap_drop ALL", name)
		}
		if svc.Environment["TZ"] != "Asia/Ho_Chi_Minh" || svc.MemLimit == "" || svc.CPUs <= 0 {
			t.Fatalf("service %s thiếu TZ/mem_limit/cpus", name)
		}
		tmpfsJoined := strings.Join(svc.Tmpfs, ",")
		for _, opt := range []string{"noexec", "nosuid", "nodev"} {
			if !strings.Contains(tmpfsJoined, opt) {
				t.Fatalf("service %s tmpfs thiếu cờ %s: %v", name, opt, svc.Tmpfs)
			}
		}
	}
	catNet := doc.Services["dlatch-sit-catalog-job"].Networks
	if !slices.Contains(catNet, "db-sit") || slices.Contains(catNet, "storage") {
		t.Fatalf("dlatch-sit-catalog-job chỉ được gắn mạng db-sit, cấm storage: %v", catNet)
	}
	subNet := doc.Services["dlatch-sit-subset-job"].Networks
	if !slices.Contains(subNet, "db-sit") || !slices.Contains(subNet, "storage") {
		t.Fatalf("dlatch-sit-subset-job phải gắn [db-sit, storage]: %v", subNet)
	}
	for _, netName := range []string{"db-sit", "storage"} {
		if n, ok := doc.Networks[netName]; !ok || !n.External {
			t.Fatalf("mạng %s phải khai báo external: true", netName)
		}
	}
}

func assertHomelabNoSecrets(t *testing.T, content string) {
	t.Helper()
	red := redact.New()
	_ = red.Text(content)
	for ruleID, count := range red.Summary().RuleHits {
		if count > 0 {
			t.Fatalf("compose.sit.tmpl.yml không được chứa bí mật/PII hardcode (kích hoạt %s)", ruleID)
		}
	}
}

func TestHomelabSITDockerComposeConfigLive(t *testing.T) {
	if os.Getenv("DLATCH_RUN_DOCKER_SMOKE") != "1" {
		t.Skip("bỏ qua kiểm docker compose config thật; đặt DLATCH_RUN_DOCKER_SMOKE=1 để chạy")
	}
	repoRoot, _ := filepath.Abs("..")
	digestHex := strings.Repeat("b", 64)
	digest := "sha256:" + digestHex
	imageRef := "ghcr.io/trinhquocthinh/nilgate@" + digest

	// Cô lập biến môi trường: xóa/rỗng DLATCH_IMAGE_DIGEST -> bắt buộc fail-closed.
	badCmd := exec.Command("docker", "compose", "-f", "deploy/homelab/compose.sit.tmpl.yml", "--project-directory", ".", "config")
	badCmd.Dir = repoRoot
	badCmd.Env = append(envWithoutKey(os.Environ(), "DLATCH_IMAGE_DIGEST"), "DLATCH_IMAGE_DIGEST=")
	if out, err := badCmd.CombinedOutput(); err == nil {
		t.Fatalf("thiếu DLATCH_IMAGE_DIGEST phải fail-closed, nhận PASS:\n%s", string(out))
	}

	// Có DLATCH_IMAGE_DIGEST -> render sạch và vượt qua verify_digest.sh.
	okCmd := exec.Command("docker", "compose", "-f", "deploy/homelab/compose.sit.tmpl.yml", "--project-directory", ".", "config")
	okCmd.Dir = repoRoot
	okCmd.Env = append(envWithoutKey(os.Environ(), "DLATCH_IMAGE_DIGEST"), "DLATCH_IMAGE_DIGEST="+digestHex)
	rendered, err := okCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose config thất bại: %v\n%s", err, string(rendered))
	}
	if !strings.Contains(string(rendered), imageRef) {
		t.Fatalf("đầu ra render thiếu exact digest %s:\n%s", imageRef, string(rendered))
	}
	if runtime.GOOS != "windows" {
		tmp := t.TempDir()
		renderedPath := filepath.Join(tmp, "rendered.yml")
		_ = os.WriteFile(renderedPath, rendered, 0o600)
		binDir := writeFakeDockerInspect(t, tmp, imageRef)
		script := filepath.Join(repoRoot, "deploy", "homelab", "verify_digest.sh")
		if out, err := runVerifyDigest(script, binDir, tmp, "--expected-digest", digest, "--image-ref", imageRef, "--compose-file", renderedPath); err != nil {
			t.Fatalf("verify_digest.sh phải PASS trên đầu ra docker compose config: %v\n%s", err, out)
		}
	}
}

func envWithoutKey(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if !strings.HasPrefix(entry, prefix) {
			out = append(out, entry)
		}
	}
	return out
}
