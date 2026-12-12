package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHomelabSITVerifyDigestBasic(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bỏ qua chạy bash verify_digest.sh trên Windows")
	}
	repoRoot, _ := filepath.Abs("..")
	script := filepath.Join(repoRoot, "deploy", "homelab", "verify_digest.sh")
	goodHex := strings.Repeat("a", 64)
	badHex := strings.Repeat("a", 63) + "b"
	goodDigest := "sha256:" + goodHex
	goodRef := "ghcr.io/trinhquocthinh/nilgate@" + goodDigest

	t.Run("ca dương pass (exit 0) và các ca âm cơ bản bị chặn", func(t *testing.T) {
		tmp := t.TempDir()
		binDir := writeFakeDockerInspect(t, tmp, goodRef)
		goodCompose := writeRenderedComposeFixture(t, tmp, "good.yml", goodRef, "")
		cleanLog := filepath.Join(tmp, "clean.log")
		buildLog := filepath.Join(tmp, "build.log")
		_ = os.WriteFile(cleanLog, []byte("Container dlatch-sit-catalog-job Started\n"), 0o600)
		_ = os.WriteFile(buildLog, []byte("Step 1/4 : Building dlatch\n"), 0o600)

		if out, err := runVerifyDigest(script, binDir, tmp, "--expected-digest", goodDigest, "--image-ref", goodRef, "--compose-file", goodCompose, "--deploy-log", cleanLog); err != nil {
			t.Fatalf("ca dương verify_digest.sh phải exit 0: err=%v out=%s", err, out)
		}

		badBinDir := writeFakeDockerInspect(t, filepath.Join(tmp, "badbin"), "ghcr.io/trinhquocthinh/nilgate@sha256:"+badHex)
		if out, err := runVerifyDigest(script, badBinDir, tmp, "--expected-digest", goodDigest, "--image-ref", goodRef, "--compose-file", goodCompose); err == nil {
			t.Fatalf("ca âm lệch RepoDigests phải exit != 0, nhận PASS:\n%s", out)
		}
		badCases := map[string][]string{
			"tag_dong_sit":     {"--expected-digest", goodDigest, "--image-ref", "ghcr.io/trinhquocthinh/nilgate:sit", "--compose-file", goodCompose},
			"compose_co_ports": {"--expected-digest", goodDigest, "--image-ref", goodRef, "--compose-file", writeRenderedComposeFixture(t, tmp, "ports.yml", goodRef, "    ports:\n      - 8080:8080\n")},
			"compose_co_build": {"--expected-digest", goodDigest, "--image-ref", goodRef, "--compose-file", writeRenderedComposeFixture(t, tmp, "build.yml", goodRef, "    build: .\n")},
			"compose_unrender": {"--expected-digest", goodDigest, "--image-ref", goodRef, "--compose-file", writeRenderedComposeFixture(t, tmp, "unrender.yml", "ghcr.io/o/nilgate@sha256:${DLATCH_IMAGE_DIGEST}", "")},
			"log_co_building":  {"--expected-digest", goodDigest, "--image-ref", goodRef, "--compose-file", goodCompose, "--deploy-log", buildLog},
			"shell_injection":  {"--expected-digest", goodDigest + ";$(id)", "--image-ref", goodRef, "--compose-file", goodCompose},
		}
		for name, args := range badCases {
			if out, err := runVerifyDigest(script, binDir, tmp, args...); err == nil {
				t.Fatalf("ca âm %s phải trả exit != 0, nhận PASS:\n%s", name, out)
			}
		}
	})
}

func TestHomelabSITVerifyDigestBypassGuards(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bỏ qua chạy bash verify_digest.sh trên Windows")
	}
	repoRoot, _ := filepath.Abs("..")
	script := filepath.Join(repoRoot, "deploy", "homelab", "verify_digest.sh")
	goodDigest := "sha256:" + strings.Repeat("a", 64)
	goodRef := "ghcr.io/trinhquocthinh/nilgate@" + goodDigest

	t.Run("chặn multi-service bypass, comment # bypass và tên tệp bắt đầu bằng dấu gạch ngang", func(t *testing.T) {
		tmp := t.TempDir()
		binDir := writeFakeDockerInspect(t, tmp, goodRef)

		// Ca 1: service #2 thiếu read_only: true cấp service (chỉ có read_only: true trong volume thụt 8 dấu cách) và user root.
		multiBypass := filepath.Join(tmp, "multi_bypass.yml")
		multiBody := fmt.Sprintf("services:\n  dlatch-sit-catalog-job:\n    image: %s\n    restart: \"no\"\n    user: \"10001:10001\"\n    read_only: true\n    security_opt:\n      - no-new-privileges:true\n    cap_drop:\n      - ALL\n  dlatch-sit-subset-job:\n    image: %s\n    restart: \"no\"\n    user: \"0:0\"\n    volumes:\n      - type: bind\n        source: /tmp/s\n        target: /run/s\n        read_only: true\n    security_opt:\n      - no-new-privileges:true\n    cap_drop:\n      - ALL\n", goodRef, goodRef)
		_ = os.WriteFile(multiBypass, []byte(multiBody), 0o600)
		if out, err := runVerifyDigest(script, binDir, tmp, "--expected-digest", goodDigest, "--image-ref", goodRef, "--compose-file", multiBypass); err == nil {
			t.Fatalf("multi-service bypass (service #2 sai rào chắn) phải FAIL, nhận PASS:\n%s", out)
		}

		// Ca 2: comment # no-new-privileges:true khi bỏ security_opt thật.
		commentBypass := filepath.Join(tmp, "comment_bypass.yml")
		commentBody := fmt.Sprintf("services:\n  dlatch-sit-catalog-job:\n    image: %s\n    restart: \"no\"\n    user: \"10001:10001\"\n    read_only: true\n    # no-new-privileges:true\n    cap_drop:\n      - ALL\n", goodRef)
		_ = os.WriteFile(commentBypass, []byte(commentBody), 0o600)
		if out, err := runVerifyDigest(script, binDir, tmp, "--expected-digest", goodDigest, "--image-ref", goodRef, "--compose-file", commentBypass); err == nil {
			t.Fatalf("comment # no-new-privileges:true bypass phải FAIL, nhận PASS:\n%s", out)
		}

		// Ca 3: tên tệp tương đối bắt đầu bằng '-' chứa ports: (không được fail-open).
		_ = writeRenderedComposeFixture(t, tmp, "-bad.yml", goodRef, "    ports:\n      - 8080:8080\n")
		if out, err := runVerifyDigest(script, binDir, tmp, "--expected-digest", goodDigest, "--image-ref", goodRef, "--compose-file", "-bad.yml"); err == nil {
			t.Fatalf("tệp bắt đầu bằng '-' (-bad.yml có ports:) phải FAIL, nhận PASS:\n%s", out)
		}
	})
}

func writeFakeDockerInspect(t *testing.T, dir, repoDigest string) string {
	t.Helper()
	_ = os.MkdirAll(dir, 0o750)
	fakeDocker := filepath.Join(dir, "docker")
	body := fmt.Sprintf("#!/usr/bin/env bash\nprintf '%%s\\n' '%s'\n", repoDigest)
	if err := os.WriteFile(fakeDocker, []byte(body), 0o755); err != nil {
		t.Fatalf("ghi fake docker: %v", err)
	}
	return dir
}

func writeRenderedComposeFixture(t *testing.T, dir, name, imageRef, extra string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	content := fmt.Sprintf("services:\n  dlatch-sit-catalog-job:\n    image: %s\n    restart: \"no\"\n    user: \"10001:10001\"\n    read_only: true\n    security_opt:\n      - no-new-privileges:true\n    cap_drop:\n      - ALL\n%s", imageRef, extra)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("ghi fixture %s: %v", name, err)
	}
	return p
}

func runVerifyDigest(script, binDir, workDir string, args ...string) (string, error) {
	cmd := exec.Command("bash", append([]string{script}, args...)...)
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}
