package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var (
	fullSHAActionPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?@[0-9a-f]{40}$`)
	secretsRefPattern    = regexp.MustCompile(`(?i)\bsecrets\s*[.\[]`)
	allowedHostedRunners = []string{"ubuntu-latest", "macos-latest", "windows-latest"}
)

type ciWorkflowDoc struct {
	Name        string                 `yaml:"name"`
	On          map[string]ciTrigger   `yaml:"on"`
	Permissions map[string]string      `yaml:"permissions"`
	Concurrency map[string]any         `yaml:"concurrency"`
	Jobs        map[string]ciJobConfig `yaml:"jobs"`
}

type ciTrigger struct {
	Branches []string `yaml:"branches"`
}

type ciJobConfig struct {
	Name        string            `yaml:"name"`
	If          string            `yaml:"if"`
	RunsOn      string            `yaml:"runs-on"`
	Permissions map[string]string `yaml:"permissions"`
	Env         map[string]string `yaml:"env"`
	Strategy    struct {
		FailFast *bool `yaml:"fail-fast"`
		Matrix   struct {
			OS []string `yaml:"os"`
		} `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []ciStepConfig `yaml:"steps"`
}

type ciStepConfig struct {
	Name string            `yaml:"name"`
	Uses string            `yaml:"uses"`
	With map[string]any    `yaml:"with"`
	Env  map[string]string `yaml:"env"`
	Run  string            `yaml:"run"`
}

func TestCIWorkflowContract(t *testing.T) {
	repoRoot := filepath.Clean("..")
	rawBytes, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("không đọc được .github/workflows/ci.yml: %v", err)
	}
	rawText := string(rawBytes)
	var doc ciWorkflowDoc
	if err := yaml.Unmarshal(rawBytes, &doc); err != nil {
		t.Fatalf("YAML .github/workflows/ci.yml không hợp lệ: %v", err)
	}

	t.Run("kích hoạt đủ 3 nhánh main/sit/prod, cấm pull_request_target, permissions contents:read và 0 secret", func(t *testing.T) {
		assertTriggersAndSecurity(t, rawText, doc)
	})

	t.Run("100% step uses ghim full 40-hex commit SHA và 100% runner là GitHub-hosted", func(t *testing.T) {
		assertPinnedActionsAndRunners(t, doc)
	})

	t.Run("job verify chạy ma trận Linux/macOS/Windows đủ make verify & yarn --cwd action verify, không ép CGO_ENABLED=0", func(t *testing.T) {
		assertVerifyJobMatrix(t, doc)
	})

	t.Run("giữ đủ job dco, goreleaser check, cross-build 5 đích và Makefile tương thích Windows", func(t *testing.T) {
		assertAuxiliaryJobsAndMakefile(t, repoRoot, doc)
	})
}

func assertTriggersAndSecurity(t *testing.T, rawText string, doc ciWorkflowDoc) {
	t.Helper()
	if _, forbidden := doc.On["pull_request_target"]; forbidden {
		t.Fatalf("cấm dùng pull_request_target trong CI công khai")
	}
	for _, ev := range []string{"push", "pull_request"} {
		trig, ok := doc.On[ev]
		if !ok {
			t.Fatalf("thiếu trigger on.%s", ev)
		}
		for _, br := range []string{"main", "sit", "prod"} {
			if !slices.Contains(trig.Branches, br) {
				t.Fatalf("on.%s.branches thiếu nhánh %q: %v", ev, br, trig.Branches)
			}
		}
	}
	if len(doc.Permissions) != 1 || doc.Permissions["contents"] != "read" {
		t.Fatalf("permissions top-level phải chỉ có contents: read, nhận %v", doc.Permissions)
	}
	if secretsRefPattern.MatchString(rawText) {
		t.Fatalf("CI công khai bắt buộc 0 secret hạ tầng (phát hiện tham chiếu secrets)")
	}
	for jobID, job := range doc.Jobs {
		for scope, level := range job.Permissions {
			if level == "write" {
				t.Fatalf("job %s không được nâng quyền write trên %s", jobID, scope)
			}
		}
		for _, step := range job.Steps {
			if strings.Contains(step.Run, "${{") {
				t.Fatalf("job %s step %q cấm nội suy trực tiếp ${{ trong run: (phải truyền qua env:)", jobID, step.Name)
			}
		}
	}
}

func assertPinnedActionsAndRunners(t *testing.T, doc ciWorkflowDoc) {
	t.Helper()
	usesCount := 0
	for jobID, job := range doc.Jobs {
		if job.RunsOn != "${{ matrix.os }}" && !slices.Contains(allowedHostedRunners, job.RunsOn) {
			t.Fatalf("job %s dùng runs-on %q không thuộc danh sách GitHub-hosted cho phép", jobID, job.RunsOn)
		}
		for _, osItem := range job.Strategy.Matrix.OS {
			if !slices.Contains(allowedHostedRunners, osItem) {
				t.Fatalf("job %s có matrix.os %q không thuộc GitHub-hosted cho phép", jobID, osItem)
			}
		}
		for _, step := range job.Steps {
			if step.Uses == "" {
				continue
			}
			usesCount++
			if !fullSHAActionPattern.MatchString(step.Uses) {
				t.Fatalf("job %s step %q chưa ghim full 40-hex SHA: %q", jobID, step.Name, step.Uses)
			}
		}
	}
	if usesCount == 0 {
		t.Fatalf("không tìm thấy step uses nào trong ci.yml")
	}
}

func assertVerifyJobMatrix(t *testing.T, doc ciWorkflowDoc) {
	t.Helper()
	job, ok := doc.Jobs["verify"]
	if !ok {
		t.Fatalf("thiếu job verify trong ci.yml")
	}
	for _, wantOS := range allowedHostedRunners {
		if !slices.Contains(job.Strategy.Matrix.OS, wantOS) {
			t.Fatalf("verify.strategy.matrix.os thiếu %q: %v", wantOS, job.Strategy.Matrix.OS)
		}
	}
	if job.Env["CGO_ENABLED"] == "0" {
		t.Fatalf("không được đặt CGO_ENABLED=0 trên job verify (cần -race trên Windows)")
	}
	var hasMakeVerify, hasActionVerify, sawCorepackEnable bool
	for _, step := range job.Steps {
		if strings.Contains(step.Uses, "actions/setup-node@") && step.With["cache"] == "yarn" && !sawCorepackEnable {
			t.Fatalf("cấm bật cache: yarn ở actions/setup-node trước bước corepack enable")
		}
		if strings.Contains(step.Run, "corepack enable") {
			sawCorepackEnable = true
		}
		if step.Env["CGO_ENABLED"] == "0" && strings.Contains(step.Run, "make verify") {
			t.Fatalf("không được đặt CGO_ENABLED=0 trên bước chạy make verify")
		}
		if strings.Contains(step.Run, "make verify") {
			hasMakeVerify = true
		}
		if strings.Contains(step.Run, "yarn --cwd action verify") {
			hasActionVerify = true
		}
	}
	if !hasMakeVerify || !hasActionVerify {
		t.Fatalf("job verify thiếu lệnh bắt buộc: makeVerify=%v actionVerify=%v", hasMakeVerify, hasActionVerify)
	}
}

func assertAuxiliaryJobsAndMakefile(t *testing.T, repoRoot string, doc ciWorkflowDoc) {
	t.Helper()
	dco, ok := doc.Jobs["dco"]
	if !ok {
		t.Fatalf("thiếu job dco trong ci.yml")
	}
	var hasFetchZero, hasSignedOff bool
	for _, step := range dco.Steps {
		if v, exists := step.With["fetch-depth"]; exists && v == 0 {
			hasFetchZero = true
		}
		if strings.Contains(step.Run, "Signed-off-by:") {
			hasSignedOff = true
		}
	}
	if !hasFetchZero || !hasSignedOff {
		t.Fatalf("job dco phải có fetch-depth: 0 và kiểm Signed-off-by:")
	}

	buildJob, ok := doc.Jobs["cross-build-and-goreleaser"]
	if !ok {
		t.Fatalf("thiếu job cross-build-and-goreleaser trong ci.yml")
	}
	var hasBuildAll, hasGoreleaserCheck bool
	for _, step := range buildJob.Steps {
		if strings.Contains(step.Run, "make build-all") {
			hasBuildAll = true
		}
		if strings.Contains(step.Uses, "goreleaser/goreleaser-action@") && step.With["args"] == "check" {
			hasGoreleaserCheck = true
		}
	}
	if !hasBuildAll || !hasGoreleaserCheck {
		t.Fatalf("job cross-build-and-goreleaser thiếu make build-all (%v) hoặc goreleaser check (%v)", hasBuildAll, hasGoreleaserCheck)
	}

	makeBytes, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	if err != nil {
		t.Fatalf("không đọc được Makefile: %v", err)
	}
	makeText := string(makeBytes)
	if !strings.Contains(makeText, "Windows_NT") {
		t.Fatalf("Makefile phải có rẽ nhánh tương thích Windows_NT để không làm hỏng PATH trên windows-latest")
	}
	for _, target := range []string{"nilgate-linux-amd64", "nilgate-linux-arm64", "nilgate-darwin-amd64", "nilgate-darwin-arm64", "nilgate-windows-amd64.exe"} {
		if !strings.Contains(makeText, target) {
			t.Fatalf("Makefile build-all thiếu đích biên dịch %s", target)
		}
	}
}
