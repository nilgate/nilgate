package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func TestHomelabProdComposeContract(t *testing.T) {
	repoRoot := filepath.Clean("..")
	t.Run("deploy/homelab/compose.prod.tmpl.yml chỉ có 1 service catalog-job trần 256m/0.5cpu, cô lập db-prod và 0 secret", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "homelab", "compose.prod.tmpl.yml"))
		if err != nil {
			t.Fatalf("không đọc được deploy/homelab/compose.prod.tmpl.yml: %v", err)
		}
		text := string(raw)
		for _, forbidden := range []string{"docker.sock", "db-sit", "ed25519_sit.key", "subset-job", "restore-drill"} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("compose.prod.tmpl.yml cấm chứa %q", forbidden)
			}
		}
		var doc homelabComposeDoc
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("YAML compose.prod.tmpl.yml không hợp lệ: %v", err)
		}
		assertHomelabProdService(t, doc)
		assertHomelabNoSecrets(t, text)
	})

	t.Run("deploy/homelab/smoke_probe.sh dùng bash strict mode, không eval/skip và có quyền 0755 trên POSIX", func(t *testing.T) {
		scriptPath := filepath.Join(repoRoot, "deploy", "homelab", "smoke_probe.sh")
		raw, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatalf("không đọc được deploy/homelab/smoke_probe.sh: %v", err)
		}
		text := string(raw)
		if !strings.Contains(text, "set -Eeuo pipefail") && !strings.Contains(text, "set -euo pipefail") {
			t.Fatalf("smoke_probe.sh phải bật strict mode (-euo pipefail)")
		}
		for _, bad := range []string{"eval ", "sh -c", "--skip-"} {
			if strings.Contains(text, bad) {
				t.Fatalf("smoke_probe.sh cấm chứa %q", bad)
			}
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(scriptPath)
			if err != nil || info.Mode().Perm()&0o100 == 0 {
				t.Fatalf("smoke_probe.sh phải có quyền thực thi: err=%v mode=%o", err, info.Mode().Perm())
			}
		}
	})
}

func assertHomelabProdService(t *testing.T, doc homelabComposeDoc) {
	t.Helper()
	if len(doc.Services) != 1 {
		t.Fatalf("compose.prod.tmpl.yml chỉ được có đúng 1 service, nhận %d", len(doc.Services))
	}
	svc, ok := doc.Services["dlatch-prod-catalog-job"]
	if !ok {
		t.Fatalf("thiếu service bắt buộc dlatch-prod-catalog-job")
	}
	wantImage := "ghcr.io/${DLATCH_IMAGE_OWNER:-trinhquocthinh}/nilgate@sha256:${DLATCH_IMAGE_DIGEST:?DLATCH_IMAGE_DIGEST is required}"
	if svc.Image != wantImage || svc.Build != nil || len(svc.Ports) != 0 {
		t.Fatalf("dlatch-prod-catalog-job sai image/build/ports: image=%q build=%v ports=%v", svc.Image, svc.Build, svc.Ports)
	}
	if svc.Restart != "no" || svc.User != "10001:10001" || !svc.ReadOnly {
		t.Fatalf("dlatch-prod-catalog-job thiếu restart=no/user=10001:10001/read_only=true")
	}
	if !slices.Contains(svc.SecurityOpt, "no-new-privileges:true") || !slices.Contains(svc.CapDrop, "ALL") {
		t.Fatalf("dlatch-prod-catalog-job thiếu no-new-privileges:true hoặc cap_drop ALL")
	}
	if svc.MemLimit != "256m" || svc.CPUs != 0.5 || svc.Environment["TZ"] != "Asia/Ho_Chi_Minh" {
		t.Fatalf("trần tài nguyên/TZ sai: mem_limit=%q cpus=%v tz=%q", svc.MemLimit, svc.CPUs, svc.Environment["TZ"])
	}
	if svc.Environment["DLATCH_SIGNING_KEY_PATH"] != "/run/secrets/dlatch/ed25519_prod.key" {
		t.Fatalf("khóa ký Prod sai: %q", svc.Environment["DLATCH_SIGNING_KEY_PATH"])
	}
	tmpfsJoined := strings.Join(svc.Tmpfs, ",")
	for _, opt := range []string{"noexec", "nosuid", "nodev"} {
		if !strings.Contains(tmpfsJoined, opt) {
			t.Fatalf("tmpfs thiếu cờ %s: %v", opt, svc.Tmpfs)
		}
	}
	if !slices.Equal(svc.Networks, []string{"db-prod"}) {
		t.Fatalf("dlatch-prod-catalog-job chỉ được gắn mạng [db-prod], nhận %v", svc.Networks)
	}
	if len(doc.Networks) != 1 || !doc.Networks["db-prod"].External {
		t.Fatalf("networks phải chỉ có duy nhất db-prod external: true, nhận %+v", doc.Networks)
	}
}

func TestHomelabProdLiveSmoke(t *testing.T) {
	if os.Getenv("DLATCH_RUN_DOCKER_SMOKE") != "1" {
		t.Skip("bỏ qua kiểm thử PG 16 Docker prod smoke; đặt DLATCH_RUN_DOCKER_SMOKE=1 để chạy")
	}
	if runtime.GOOS == "windows" {
		t.Skip("bỏ qua chạy bash smoke_probe.sh trên Windows")
	}
	repoRoot, _ := filepath.Abs("..")
	renderedPath, digest, imageRef := renderProdComposeLive(t, repoRoot)

	t.Run("smoke_probe.sh PASS trên PG 16 Docker thật và thoát mã 2 (0 rò mật khẩu) khi dừng DB", func(t *testing.T) {
		runLiveProdSmokeScenario(t, repoRoot, renderedPath, digest, imageRef)
	})
}

func renderProdComposeLive(t *testing.T, repoRoot string) (string, string, string) {
	t.Helper()
	digestHex := strings.Repeat("c", 64)
	digest := "sha256:" + digestHex
	imageRef := "ghcr.io/trinhquocthinh/nilgate@" + digest

	badCmd := exec.Command("docker", "compose", "-f", "deploy/homelab/compose.prod.tmpl.yml", "--project-directory", ".", "config")
	badCmd.Dir = repoRoot
	badCmd.Env = append(envWithoutKey(os.Environ(), "DLATCH_IMAGE_DIGEST"), "DLATCH_IMAGE_DIGEST=")
	if out, err := badCmd.CombinedOutput(); err == nil {
		t.Fatalf("thiếu DLATCH_IMAGE_DIGEST phải fail-closed, nhận PASS:\n%s", string(out))
	}

	okCmd := exec.Command("docker", "compose", "-f", "deploy/homelab/compose.prod.tmpl.yml", "--project-directory", ".", "config")
	okCmd.Dir = repoRoot
	okCmd.Env = append(envWithoutKey(os.Environ(), "DLATCH_IMAGE_DIGEST"), "DLATCH_IMAGE_DIGEST="+digestHex)
	rendered, err := okCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose config prod thất bại: %v\n%s", err, string(rendered))
	}
	text := string(rendered)
	if !strings.Contains(text, imageRef) || !strings.Contains(text, "268435456") {
		t.Fatalf("đầu ra render thiếu exact digest hoặc mem_limit 268435456:\n%s", text)
	}
	renderedPath := filepath.Join(t.TempDir(), "rendered.prod.yml")
	if err := os.WriteFile(renderedPath, rendered, 0o600); err != nil {
		t.Fatalf("ghi rendered.prod.yml: %v", err)
	}
	return renderedPath, digest, imageRef
}

func runLiveProdSmokeScenario(t *testing.T, repoRoot, renderedPath, digest, imageRef string) {
	t.Helper()
	realDocker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatalf("không tìm thấy binary docker: %v", err)
	}
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	netName := "dlatch_prod_smoke_net_" + suffix
	pgName := "dlatch_prod_smoke_pg_" + suffix
	roPass := "synth_prod_ro_pass_local"

	t.Cleanup(func() {
		_, _ = exec.Command(realDocker, "rm", "-f", pgName).CombinedOutput()
		_, _ = exec.Command(realDocker, "network", "rm", netName).CombinedOutput()
	})
	startIsolatedProdPG16(t, realDocker, repoRoot, netName, pgName, roPass)

	tmp := t.TempDir()
	binDir := writeFakeDockerInspect(t, tmp, imageRef)
	writeDockerPsqlShim(t, binDir, realDocker, netName)
	script := filepath.Join(repoRoot, "deploy", "homelab", "smoke_probe.sh")
	env := []string{
		"PGHOST=" + pgName, "PGPORT=5432", "PGDATABASE=dlatch_prod",
		"PGUSER=dlatch_catalog_ro", "PGPASSWORD=" + roPass, "PGCONNECT_TIMEOUT=3",
	}
	args := []string{"--ghcr-digest", digest, "--sit-digest", digest, "--image-ref", imageRef, "--compose-file", renderedPath}
	if out, code := runSmokeProbe(script, binDir, tmp, env, args...); code != 0 {
		t.Fatalf("smoke_probe.sh phải PASS trên PG 16 thật (exit 0), nhận exit=%d:\n%s", code, out)
	}
	if out, err := exec.Command(realDocker, "stop", pgName).CombinedOutput(); err != nil {
		t.Fatalf("dừng container PG 16 thất bại: %v\n%s", err, string(out))
	}
	out, code := runSmokeProbe(script, binDir, tmp, env, args...)
	if code != 2 {
		t.Fatalf("khi DB dừng, smoke_probe.sh phải thoát mã 2, nhận exit=%d:\n%s", code, out)
	}
	if strings.Contains(out, roPass) {
		t.Fatalf("rò rỉ mật khẩu PG trong output lỗi smoke_probe.sh:\n%s", out)
	}
	_, _ = exec.Command(realDocker, "rm", "-f", pgName).CombinedOutput()
	_, _ = exec.Command(realDocker, "network", "rm", netName).CombinedOutput()
	assertZeroProdSmokeResidue(t, realDocker, netName, pgName)
}

func startIsolatedProdPG16(t *testing.T, realDocker, repoRoot, netName, pgName, roPass string) {
	t.Helper()
	if out, err := exec.Command(realDocker, "network", "create", netName).CombinedOutput(); err != nil {
		t.Fatalf("tạo mạng Docker tạm thất bại: %v\n%s", err, string(out))
	}
	runArgs := []string{
		"run", "-d", "--name", pgName, "--network", netName,
		"-e", "POSTGRES_USER=dlatch_prod_admin", "-e", "POSTGRES_PASSWORD=synth_prod_admin_local", "-e", "POSTGRES_DB=dlatch_prod",
		"postgres:16-alpine",
	}
	if out, err := exec.Command(realDocker, runArgs...).CombinedOutput(); err != nil {
		t.Fatalf("khởi chạy postgres:16-alpine thất bại: %v\n%s", err, string(out))
	}
	ready := false
	for range 30 {
		if err := exec.Command(realDocker, "exec", pgName, "pg_isready", "-U", "dlatch_prod_admin", "-d", "dlatch_prod").Run(); err == nil {
			ready = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("PG 16 tạm không sẵn sàng sau 15 giây")
	}
	initSQL := readRepoSQLFile(t, repoRoot, "deploy/sql/init_catalog_ro.sql")
	cmd := exec.Command(realDocker, "exec", "-i", pgName, "psql", "-U", "dlatch_prod_admin", "-d", "dlatch_prod", "-v", "ON_ERROR_STOP=1", "-v", "dlatch_catalog_ro_password="+roPass)
	cmd.Stdin = strings.NewReader(initSQL)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nạp init_catalog_ro.sql thất bại: %v\n%s", err, string(out))
	}
}

func writeDockerPsqlShim(t *testing.T, binDir, realDocker, netName string) {
	t.Helper()
	shim := fmt.Sprintf("#!/usr/bin/env bash\nexec '%s' run --rm -i --network '%s' -e PGHOST -e PGPORT -e PGDATABASE -e PGUSER -e PGPASSWORD -e PGCONNECT_TIMEOUT -e PGAPPNAME postgres:16-alpine psql \"$@\"\n", realDocker, netName)
	if err := os.WriteFile(filepath.Join(binDir, "psql"), []byte(shim), 0o755); err != nil {
		t.Fatalf("ghi psql shim: %v", err)
	}
}

func assertZeroProdSmokeResidue(t *testing.T, realDocker, netName, pgName string) {
	t.Helper()
	psOut, err := exec.Command(realDocker, "ps", "-a", "--filter", "name="+pgName, "-q").CombinedOutput()
	if err != nil || strings.TrimSpace(string(psOut)) != "" {
		t.Fatalf("còn container tồn dư sau smoke test: err=%v out=%s", err, string(psOut))
	}
	netOut, err := exec.Command(realDocker, "network", "ls", "--filter", "name="+netName, "-q").CombinedOutput()
	if err != nil || strings.TrimSpace(string(netOut)) != "" {
		t.Fatalf("còn network tồn dư sau smoke test: err=%v out=%s", err, string(netOut))
	}
}
