package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

var (
	dockerfileDigestPattern = regexp.MustCompile(`@sha256:[0-9a-f]{64}(\s|$)`)
	nonGitHubSecretPattern  = regexp.MustCompile(`(?i)\bsecrets\s*(?:\.\s*([A-Za-z0-9_]+)|\[\s*['"]([^'"]+)['"]\s*\])`)
)

func TestImageBuildAndWorkflowContract(t *testing.T) {
	repoRoot := filepath.Clean("..")

	t.Run(".dockerignore tồn tại và chặn .git, ._* (macOS), .env*, action/ và testdata/", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, ".dockerignore"))
		if err != nil {
			t.Fatalf("không đọc được .dockerignore: %v", err)
		}
		lines := parseNonEmptyLines(string(raw))
		for _, want := range []string{".git", "._*", ".env*", "action/", "testdata/"} {
			if !slices.Contains(lines, want) {
				t.Fatalf(".dockerignore thiếu mẫu loại trừ bắt buộc %q", want)
			}
		}
	})

	t.Run("Dockerfile đa tầng tối giản: ghim @sha256, FROM scratch, uid 10001, 0 shell, 0 EXPOSE, 0 apk add", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "Dockerfile"))
		if err != nil {
			t.Fatalf("không đọc được Dockerfile: %v", err)
		}
		assertDockerfileContract(t, string(raw))
	})

	t.Run(".github/workflows/image.yml ghim full SHA, provenance=false, sbom=false, cache riêng và 0 secret hạ tầng", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "image.yml"))
		if err != nil {
			t.Fatalf("không đọc được .github/workflows/image.yml: %v", err)
		}
		var doc ciWorkflowDoc
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("YAML .github/workflows/image.yml không hợp lệ: %v", err)
		}
		assertImageWorkflowContract(t, string(raw), doc)
	})
}

func parseNonEmptyLines(content string) []string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			out = append(out, trimmed)
		}
	}
	return out
}

func assertDockerfileContract(t *testing.T, content string) {
	t.Helper()
	var fromLines []string
	for _, line := range parseNonEmptyLines(content) {
		upper := strings.ToUpper(line)
		if strings.HasPrefix(upper, "EXPOSE ") || upper == "EXPOSE" {
			t.Fatalf("Dockerfile cấm khai báo EXPOSE: %s", line)
		}
		if strings.Contains(line, "apk add") {
			t.Fatalf("Dockerfile cấm chạy apk add làm lệch tái lập build: %s", line)
		}
		if strings.HasPrefix(upper, "FROM ") {
			fromLines = append(fromLines, line)
		}
	}
	if len(fromLines) < 2 {
		t.Fatalf("Dockerfile phải là multi-stage (>= 2 lệnh FROM), nhận %d", len(fromLines))
	}
	if strings.TrimSpace(fromLines[len(fromLines)-1]) != "FROM scratch" {
		t.Fatalf("tầng runtime cuối cùng phải là 'FROM scratch', nhận %q", fromLines[len(fromLines)-1])
	}
	for _, fl := range fromLines[:len(fromLines)-1] {
		if !dockerfileDigestPattern.MatchString(fl) {
			t.Fatalf("lệnh FROM nền chưa ghim @sha256:<64-hex>: %q", fl)
		}
	}
	for _, required := range []string{"CGO_ENABLED=0", "-trimpath", "-buildvcs=false", "USER 10001:10001", "TZ=Asia/Ho_Chi_Minh", "ARG SOURCE_DATE_EPOCH"} {
		if !strings.Contains(content, required) {
			t.Fatalf("Dockerfile thiếu cấu hình bắt buộc %q", required)
		}
	}
}

func assertImageWorkflowContract(t *testing.T, rawText string, doc ciWorkflowDoc) {
	t.Helper()
	if _, forbidden := doc.On["pull_request_target"]; forbidden {
		t.Fatalf("image.yml cấm dùng pull_request_target")
	}
	if len(doc.Permissions) != 1 || doc.Permissions["contents"] != "read" {
		t.Fatalf("permissions top-level của image.yml phải là contents: read, nhận %v", doc.Permissions)
	}
	for _, m := range nonGitHubSecretPattern.FindAllStringSubmatch(rawText, -1) {
		name := m[1]
		if name == "" {
			name = m[2]
		}
		if !strings.EqualFold(name, "GITHUB_TOKEN") {
			t.Fatalf("image.yml cấm dùng secret hạ tầng ngoài GITHUB_TOKEN, phát hiện %q", name)
		}
	}
	assertImageJobsSecurityAndBuildx(t, doc)
}

func assertImageJobsSecurityAndBuildx(t *testing.T, doc ciWorkflowDoc) {
	t.Helper()
	var sawBuildPush, sawCacheFrom, sawCacheTo, sawRewriteTS bool
	for jobID, job := range doc.Jobs {
		if !slices.Contains(allowedHostedRunners, job.RunsOn) {
			t.Fatalf("job %s dùng runs-on %q không thuộc GitHub-hosted cho phép", jobID, job.RunsOn)
		}
		assertImageJobPermissions(t, jobID, job)
		for _, step := range job.Steps {
			if strings.Contains(step.Run, "${{") {
				t.Fatalf("job %s step %q cấm nội suy ${{ trong run:", jobID, step.Name)
			}
			if step.Uses != "" && !fullSHAActionPattern.MatchString(step.Uses) {
				t.Fatalf("job %s step %q chưa ghim full 40-hex SHA: %q", jobID, step.Name, step.Uses)
			}
			if strings.Contains(step.Uses, "docker/build-push-action@") {
				sawBuildPush = true
				checkBuildPushStep(t, jobID, step, &sawCacheFrom, &sawCacheTo, &sawRewriteTS)
			}
		}
	}
	if !sawBuildPush || !sawCacheFrom || !sawCacheTo || !sawRewriteTS {
		t.Fatalf("image.yml thiếu cấu hình buildx chuẩn: buildPush=%v cacheFrom=%v cacheTo=%v rewriteTS=%v",
			sawBuildPush, sawCacheFrom, sawCacheTo, sawRewriteTS)
	}
}

func assertImageJobPermissions(t *testing.T, jobID string, job ciJobConfig) {
	t.Helper()
	switch jobID {
	case "verify-image":
		for scope, level := range job.Permissions {
			if level == "write" {
				t.Fatalf("job PR %s cấm nâng quyền write trên %s", jobID, scope)
			}
		}
	case "publish-image":
		if !strings.Contains(job.If, "refs/heads/sit") {
			t.Fatalf("job %s bắt buộc khóa github.ref == 'refs/heads/sit' trong if:, nhận %q", jobID, job.If)
		}
		for scope, level := range job.Permissions {
			if level == "write" && scope != "packages" {
				t.Fatalf("job %s chỉ được phép packages: write, cấm %s: %s", jobID, scope, level)
			}
		}
	default:
		for scope, level := range job.Permissions {
			if level == "write" {
				t.Fatalf("job %s không được nâng quyền write trên %s", jobID, scope)
			}
		}
	}
}

func checkBuildPushStep(t *testing.T, jobID string, step ciStepConfig, sawCacheFrom, sawCacheTo, sawRewriteTS *bool) {
	t.Helper()
	if prov, ok := step.With["provenance"].(bool); !ok || prov {
		t.Fatalf("job %s phải đặt provenance: false trên build-push-action", jobID)
	}
	if sbom, ok := step.With["sbom"].(bool); !ok || sbom {
		t.Fatalf("job %s phải đặt sbom: false trên build-push-action", jobID)
	}
	if cf, ok := step.With["cache-from"].(string); ok && strings.Contains(cf, "/nilgate-cache:") {
		*sawCacheFrom = true
	}
	ct, hasCT := step.With["cache-to"].(string)
	if hasCT && strings.Contains(ct, "/nilgate-cache:") {
		*sawCacheTo = true
	}
	out, _ := step.With["outputs"].(string)
	if strings.Contains(out, "rewrite-timestamp=true") {
		*sawRewriteTS = true
	}
	if jobID == "verify-image" && (hasCT || strings.Contains(out, "push=true")) {
		t.Fatalf("job PR verify-image cấm cache-to và cấm push=true")
	}
	if tags, ok := step.With["tags"].(string); ok && strings.Contains(tags, "nilgate-cache") {
		t.Fatalf("job %s không được ghi image đích chung gói với nilgate-cache", jobID)
	}
}

type ociIndex struct {
	Manifests []struct {
		Digest string `json:"digest"`
	} `json:"manifests"`
}

type ociManifest struct {
	Config struct {
		Digest string `json:"digest"`
	} `json:"config"`
	Layers []struct {
		Digest string `json:"digest"`
	} `json:"layers"`
}

type ociImageConfig struct {
	Config struct {
		User         string              `json:"User"`
		Env          []string            `json:"Env"`
		Entrypoint   []string            `json:"Entrypoint"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
	} `json:"config"`
}

func runDockerTimeout(repoRoot string, timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	return string(out), err
}
