package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHomelabProdSmokeProbeScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bỏ qua chạy bash smoke_probe.sh trên Windows")
	}
	repoRoot, _ := filepath.Abs("..")
	script := filepath.Join(repoRoot, "deploy", "homelab", "smoke_probe.sh")
	goodDigest := "sha256:" + strings.Repeat("d", 64)
	badDigest := "sha256:" + strings.Repeat("d", 63) + "e"
	goodRef := "ghcr.io/trinhquocthinh/nilgate@" + goodDigest

	t.Run("ca dương: 3 digest khớp + compose prod chuẩn + pgpass 0600 -> exit 0 và 0 secret trên argv psql", func(t *testing.T) {
		runSmokeProbePositiveCase(t, script, goodDigest, goodRef)
	})
	t.Run("ca âm digest, compose prod và tài nguyên vượt trần đều thoát mã 2", func(t *testing.T) {
		runSmokeProbeNegativeComposeCases(t, script, goodDigest, badDigest, goodRef)
	})
	t.Run("ca âm role, quyền pgpass 0644, symlink và lỗi kết nối psql đều thoát mã 2 không rò mật khẩu", func(t *testing.T) {
		runSmokeProbeNegativeDBCases(t, script, goodDigest, goodRef)
	})
}

func runSmokeProbePositiveCase(t *testing.T, script, goodDigest, goodRef string) {
	t.Helper()
	tmp := t.TempDir()
	binDir := writeFakeDockerInspect(t, tmp, goodRef)
	argvLog := filepath.Join(tmp, "psql_argv.log")
	writeFakePsql(t, binDir, 0, "PROBE_OK", argvLog)
	goodCompose := writeProdComposeFixture(t, tmp, "prod_ok.yml", goodRef, "256m", "0.5", "/run/secrets/dlatch/ed25519_prod.key", "db-prod", "")
	pgpass := filepath.Join(tmp, ".pgpass")
	secretPass := "synth_never_expose_secret_99"
	_ = os.WriteFile(pgpass, []byte("127.0.0.1:5432:dlatch_prod:dlatch_catalog_ro:"+secretPass+"\n"), 0o600)

	env := []string{"PGHOST=127.0.0.1", "PGPORT=5432", "PGDATABASE=dlatch_prod", "PGUSER=dlatch_catalog_ro", "PGPASSWORD=" + secretPass}
	out, code := runSmokeProbe(script, binDir, tmp, env,
		"--ghcr-digest", goodDigest, "--sit-digest", goodDigest, "--image-ref", goodRef,
		"--compose-file", goodCompose, "--pgpass-file", pgpass,
	)
	if code != 0 {
		t.Fatalf("ca dương smoke_probe.sh phải thoát mã 0, nhận exit=%d:\n%s", code, out)
	}
	argvBytes, err := os.ReadFile(argvLog)
	if err != nil {
		t.Fatalf("không đọc được log argv fake psql: %v", err)
	}
	argvText := string(argvBytes)
	if strings.Contains(argvText, secretPass) || strings.Contains(argvText, "postgres://") {
		t.Fatalf("cấm truyền mật khẩu hoặc DSN trên dòng lệnh psql: %q", argvText)
	}
}

func runSmokeProbeNegativeComposeCases(t *testing.T, script, goodDigest, badDigest, goodRef string) {
	t.Helper()
	tmp := t.TempDir()
	binDir := writeFakeDockerInspect(t, tmp, goodRef)
	writeFakePsql(t, binDir, 0, "PROBE_OK", "")
	goodCompose := writeProdComposeFixture(t, tmp, "ok.yml", goodRef, "256m", "0.5", "/run/secrets/dlatch/ed25519_prod.key", "db-prod", "")
	env := []string{"PGHOST=127.0.0.1", "PGDATABASE=dlatch_prod", "PGUSER=dlatch_catalog_ro"}

	cases := map[string][]string{
		"lech_sit_digest":     {"--ghcr-digest", goodDigest, "--sit-digest", badDigest, "--image-ref", goodRef, "--compose-file", goodCompose},
		"lech_ghcr_digest":    {"--ghcr-digest", badDigest, "--sit-digest", goodDigest, "--image-ref", goodRef, "--compose-file", goodCompose},
		"injection_sit":       {"--ghcr-digest", goodDigest, "--sit-digest", goodDigest + ";$(id)", "--image-ref", goodRef, "--compose-file", goodCompose},
		"co_subset_job":       {"--ghcr-digest", goodDigest, "--sit-digest", goodDigest, "--image-ref", goodRef, "--compose-file", writeProdComposeFixture(t, tmp, "subset.yml", goodRef, "256m", "0.5", "/run/secrets/dlatch/ed25519_prod.key", "db-prod", extraSubsetService(goodRef))},
		"co_mang_storage":     {"--ghcr-digest", goodDigest, "--sit-digest", goodDigest, "--image-ref", goodRef, "--compose-file", writeProdComposeFixture(t, tmp, "storage.yml", goodRef, "256m", "0.5", "/run/secrets/dlatch/ed25519_prod.key", "storage", "")},
		"co_mang_db_sit":      {"--ghcr-digest", goodDigest, "--sit-digest", goodDigest, "--image-ref", goodRef, "--compose-file", writeProdComposeFixture(t, tmp, "dbsit.yml", goodRef, "256m", "0.5", "/run/secrets/dlatch/ed25519_prod.key", "db-sit", "")},
		"co_khoa_sit":         {"--ghcr-digest", goodDigest, "--sit-digest", goodDigest, "--image-ref", goodRef, "--compose-file", writeProdComposeFixture(t, tmp, "sitkey.yml", goodRef, "256m", "0.5", "/run/secrets/dlatch/ed25519_sit.key", "db-prod", "")},
		"vuot_mem_limit_512m": {"--ghcr-digest", goodDigest, "--sit-digest", goodDigest, "--image-ref", goodRef, "--compose-file", writeProdComposeFixture(t, tmp, "mem512.yml", goodRef, "512m", "0.5", "/run/secrets/dlatch/ed25519_prod.key", "db-prod", "")},
		"vuot_cpus_1_0":       {"--ghcr-digest", goodDigest, "--sit-digest", goodDigest, "--image-ref", goodRef, "--compose-file", writeProdComposeFixture(t, tmp, "cpu1.yml", goodRef, "256m", "1.0", "/run/secrets/dlatch/ed25519_prod.key", "db-prod", "")},
	}
	for name, args := range cases {
		if out, code := runSmokeProbe(script, binDir, tmp, env, args...); code != 2 {
			t.Fatalf("ca âm %s phải thoát mã 2, nhận exit=%d:\n%s", name, code, out)
		}
	}
}

func runSmokeProbeNegativeDBCases(t *testing.T, script, goodDigest, goodRef string) {
	t.Helper()
	tmp := t.TempDir()
	binDir := writeFakeDockerInspect(t, tmp, goodRef)
	writeFakePsql(t, binDir, 0, "PROBE_OK", "")
	goodCompose := writeProdComposeFixture(t, tmp, "ok.yml", goodRef, "\"268435456\"", "0.5", "/run/secrets/dlatch/ed25519_prod.key", "db-prod", "")
	baseArgs := []string{"--ghcr-digest", goodDigest, "--sit-digest", goodDigest, "--image-ref", goodRef, "--compose-file", goodCompose}

	// Ca âm 1: PGUSER=postgres -> bắt buộc từ chối (exit 2).
	if out, code := runSmokeProbe(script, binDir, tmp, []string{"PGHOST=127.0.0.1", "PGDATABASE=dlatch_prod", "PGUSER=postgres"}, baseArgs...); code != 2 {
		t.Fatalf("PGUSER=postgres phải thoát mã 2, nhận exit=%d:\n%s", code, out)
	}

	// Ca âm 2: --pgpass-file quyền 0644 và symlink -> thoát mã 2.
	badModePass := filepath.Join(tmp, "bad_mode.pgpass")
	_ = os.WriteFile(badModePass, []byte("127.0.0.1:5432:db:dlatch_catalog_ro:synth\n"), 0o644)
	envRO := []string{"PGHOST=127.0.0.1", "PGDATABASE=dlatch_prod", "PGUSER=dlatch_catalog_ro"}
	if out, code := runSmokeProbe(script, binDir, tmp, envRO, append(baseArgs, "--pgpass-file", badModePass)...); code != 2 {
		t.Fatalf("pgpass-file quyền 0644 phải thoát mã 2, nhận exit=%d:\n%s", code, out)
	}
	symPass := filepath.Join(tmp, "sym.pgpass")
	_ = os.Symlink(badModePass, symPass)
	if out, code := runSmokeProbe(script, binDir, tmp, envRO, append(baseArgs, "--pgpass-file", symPass)...); code != 2 {
		t.Fatalf("pgpass-file là symlink phải thoát mã 2, nhận exit=%d:\n%s", code, out)
	}

	// Ca âm 3: psql lỗi kết nối (và giả lập stderr chứa mật khẩu + DETAIL) -> thoát mã 2 và 0 byte mật khẩu lọt ra.
	failBin := writeFakeDockerInspect(t, filepath.Join(tmp, "failbin"), goodRef)
	secretPass := "synth_leaked_pg_secret_42"
	writeFakePsql(t, failBin, 2, "FATAL: password failed DETAIL: "+secretPass, "")
	envLeak := append(envRO, "PGPASSWORD="+secretPass)
	out, code := runSmokeProbe(script, failBin, tmp, envLeak, baseArgs...)
	if code != 2 {
		t.Fatalf("psql lỗi kết nối phải thoát mã 2, nhận exit=%d:\n%s", code, out)
	}
	if strings.Contains(out, secretPass) || strings.Contains(out, "DETAIL:") {
		t.Fatalf("output lỗi smoke_probe.sh không được rò mật khẩu hay DETAIL: %s", out)
	}
}

func writeFakePsql(t *testing.T, binDir string, exitCode int, msg, argvLog string) {
	t.Helper()
	var sb strings.Builder
	sb.WriteString("#!/usr/bin/env bash\n")
	if argvLog != "" {
		fmt.Fprintf(&sb, "printf '%%s\\n' \"$*\" > '%s'\n", argvLog)
	}
	if exitCode == 0 {
		fmt.Fprintf(&sb, "printf '%%s\\n' '%s'\nexit 0\n", msg)
	} else {
		fmt.Fprintf(&sb, "printf '%%s\\n' '%s' >&2\nexit %d\n", msg, exitCode)
	}
	if err := os.WriteFile(filepath.Join(binDir, "psql"), []byte(sb.String()), 0o755); err != nil {
		t.Fatalf("ghi fake psql: %v", err)
	}
}

func writeProdComposeFixture(t *testing.T, dir, name, imageRef, memLimit, cpus, keyPath, netName, extra string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	body := fmt.Sprintf(`services:
  dlatch-prod-catalog-job:
    image: %s
    restart: "no"
    user: "10001:10001"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    mem_limit: %s
    cpus: %s
    environment:
      TZ: Asia/Ho_Chi_Minh
      DLATCH_SIGNING_KEY_PATH: %s
    networks:
      - %s
%snetworks:
  %s:
    external: true
`, imageRef, memLimit, cpus, keyPath, netName, extra, netName)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("ghi fixture %s: %v", name, err)
	}
	return p
}

func extraSubsetService(imageRef string) string {
	return fmt.Sprintf(`  dlatch-prod-subset-job:
    image: %s
    restart: "no"
    user: "10001:10001"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    mem_limit: 256m
    cpus: 0.5
`, imageRef)
}

func runSmokeProbe(script, binDir, workDir string, extraEnv []string, args ...string) (string, int) {
	cmd := exec.Command("bash", append([]string{script}, args...)...)
	cmd.Dir = workDir
	baseEnv := envWithoutKey(os.Environ(), "PGHOST")
	baseEnv = envWithoutKey(baseEnv, "PGPORT")
	baseEnv = envWithoutKey(baseEnv, "PGDATABASE")
	baseEnv = envWithoutKey(baseEnv, "PGUSER")
	baseEnv = envWithoutKey(baseEnv, "PGPASSWORD")
	baseEnv = envWithoutKey(baseEnv, "PGPASSFILE")
	cmd.Env = append(baseEnv, "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	cmd.Env = append(cmd.Env, extraEnv...)
	out, err := cmd.CombinedOutput()
	return string(out), extractExitCode(err)
}

func extractExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}
