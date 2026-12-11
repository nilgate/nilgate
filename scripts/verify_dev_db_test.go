package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nilgate/nilgate/internal/redact"
	"go.yaml.in/yaml/v3"
)

type composeDevFile struct {
	Services map[string]composeDevService `yaml:"services"`
	Networks map[string]composeDevNetwork `yaml:"networks"`
	Volumes  map[string]any               `yaml:"volumes"`
}

type composeDevService struct {
	Image       string            `yaml:"image"`
	Ports       []string          `yaml:"ports"`
	SecurityOpt []string          `yaml:"security_opt"`
	MemLimit    string            `yaml:"mem_limit"`
	CPUs        float64           `yaml:"cpus"`
	Environment map[string]string `yaml:"environment"`
	Healthcheck struct {
		Test []string `yaml:"test"`
	} `yaml:"healthcheck"`
	Volumes  []string `yaml:"volumes"`
	Networks []string `yaml:"networks"`
}

type composeDevNetwork struct {
	Driver   string `yaml:"driver"`
	Internal *bool  `yaml:"internal"`
}

func TestDevComposeAndEnvExampleContract(t *testing.T) {
	repoRoot := filepath.Clean("..")

	t.Run("docker-compose.dev.yml tồn tại đúng tên, gắn 127.0.0.1, có healthcheck và chống 4 bẫy Docker", func(t *testing.T) {
		if _, err := os.Stat(filepath.Join(repoRoot, "docker-compose.override.yml")); !os.IsNotExist(err) {
			t.Fatalf("cấm tạo docker-compose.override.yml ở gốc kho")
		}
		raw, err := os.ReadFile(filepath.Join(repoRoot, "docker-compose.dev.yml"))
		if err != nil {
			t.Fatalf("không đọc được docker-compose.dev.yml: %v", err)
		}
		var doc composeDevFile
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("YAML docker-compose.dev.yml không hợp lệ: %v", err)
		}
		assertPostgresServiceContract(t, doc)
	})

	t.Run(".env.example chứa đủ 10 biến chuẩn và 0 bí mật thật theo BR-017", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, ".env.example"))
		if err != nil {
			t.Fatalf("không đọc được .env.example: %v", err)
		}
		kv := parseEnvExampleKeys(string(raw))
		requiredKeys := []string{
			"POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB", "DLATCH_DEV_PG_PORT",
			"DLATCH_CATALOG_RO_DSN", "DLATCH_SUBSET_RO_DSN", "DLATCH_SUBSET_HMAC_KEY",
			"DLATCH_SIGNING_KEY_PATH", "DLATCH_S3_ENDPOINT", "NO_COLOR",
		}
		for _, k := range requiredKeys {
			if _, ok := kv[k]; !ok {
				t.Fatalf(".env.example thiếu khóa bắt buộc %s", k)
			}
		}
		assertEnvExampleNoRealSecrets(t, string(raw), kv)
	})
}

func assertPostgresServiceContract(t *testing.T, doc composeDevFile) {
	t.Helper()
	for svcName, svc := range doc.Services {
		for _, p := range svc.Ports {
			if !strings.HasPrefix(p, "127.0.0.1:") {
				t.Fatalf("dịch vụ %s mở cổng %q không gắn 127.0.0.1: (cấm mở 0.0.0.0)", svcName, p)
			}
		}
	}
	pg, ok := doc.Services["postgres"]
	if !ok || pg.Image != "postgres:16-alpine" || len(pg.Ports) == 0 {
		t.Fatalf("services.postgres phải dùng postgres:16-alpine và gắn cổng 127.0.0.1")
	}
	if !slices.Contains(pg.SecurityOpt, "no-new-privileges:true") {
		t.Fatalf("thiếu security_opt no-new-privileges:true")
	}
	if strings.TrimSpace(pg.MemLimit) == "" || pg.CPUs <= 0 {
		t.Fatalf("thiếu giới hạn tài nguyên mem_limit/cpus cho postgres: mem=%q cpus=%v", pg.MemLimit, pg.CPUs)
	}
	if pg.Environment["TZ"] != "Asia/Ho_Chi_Minh" {
		t.Fatalf("TZ phải là Asia/Ho_Chi_Minh, nhận %q", pg.Environment["TZ"])
	}
	if !strings.Contains(strings.Join(pg.Healthcheck.Test, " "), "pg_isready") {
		t.Fatalf("healthcheck phải dùng pg_isready, nhận %v", pg.Healthcheck.Test)
	}
	if !slices.Contains(pg.Networks, "dlatch_dev_net") || !slices.Contains(pg.Volumes, "dlatch_dev_pgdata:/var/lib/postgresql/data") {
		t.Fatalf("postgres phải gắn network dlatch_dev_net và volume dlatch_dev_pgdata")
	}
	netCfg, ok := doc.Networks["dlatch_dev_net"]
	if !ok || netCfg.Driver != "bridge" || netCfg.Internal == nil || *netCfg.Internal {
		t.Fatalf("network dlatch_dev_net phải khai báo driver=bridge và internal=false")
	}
	if _, ok := doc.Volumes["dlatch_dev_pgdata"]; !ok {
		t.Fatalf("thiếu named volume dlatch_dev_pgdata")
	}
}

func parseEnvExampleKeys(content string) map[string]string {
	kv := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if k, v, ok := strings.Cut(trimmed, "="); ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return kv
}

func assertEnvExampleNoRealSecrets(t *testing.T, content string, kv map[string]string) {
	t.Helper()
	red := redact.New()
	_ = red.Text(content)
	hits := red.Summary().RuleHits
	for _, ruleID := range []string{"github_token", "aws_access_key", "api_secret_key", "jwt_raw", "jwt_bearer", "pem_private_key"} {
		if hits[ruleID] > 0 {
			t.Fatalf(".env.example không được chứa dấu hiệu bí mật thật (%s)", ruleID)
		}
	}
	if kv["POSTGRES_PASSWORD"] != "dlatch_dev_local_only" && kv["POSTGRES_PASSWORD"] != "CHANGE_ME_LOCAL_ONLY" {
		t.Fatalf("POSTGRES_PASSWORD trong .env.example phải là placeholder cục bộ an toàn, nhận %q", kv["POSTGRES_PASSWORD"])
	}
	for _, dsnKey := range []string{"DLATCH_CATALOG_RO_DSN", "DLATCH_SUBSET_RO_DSN"} {
		val := kv[dsnKey]
		if !strings.Contains(val, "127.0.0.1") && !strings.Contains(val, ".invalid") {
			t.Fatalf("%s trong .env.example phải trỏ về 127.0.0.1 hoặc .invalid, nhận %q", dsnKey, val)
		}
	}
}

func TestDevComposeDockerSmoke(t *testing.T) {
	if os.Getenv("DLATCH_RUN_DOCKER_SMOKE") != "1" {
		t.Skip("bỏ qua smoke test Docker; đặt DLATCH_RUN_DOCKER_SMOKE=1 để chạy")
	}

	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("không phân giải được gốc kho: %v", err)
	}
	port := pickFreeLoopbackPort(t)
	projectName := "dlatch_dev_smoke"
	env := append(os.Environ(), fmt.Sprintf("DLATCH_DEV_PG_PORT=%d", port), "POSTGRES_USER=dlatch_dev", "POSTGRES_PASSWORD=dlatch_dev_local_only", "POSTGRES_DB=dlatch_dev")

	t.Cleanup(func() {
		_, _ = runComposeCmd(repoRoot, env, projectName, "down", "--remove-orphans", "-v")
	})

	t.Run("khởi chạy postgres healthy trên 127.0.0.1, bắt tay SSLRequest, SELECT 1 và dọn sạch 0 tồn dư", func(t *testing.T) {
		if out, err := runComposeCmd(repoRoot, env, projectName, "up", "-d", "--wait"); err != nil {
			t.Fatalf("docker compose up -d --wait thất bại: %v\n%s", err, out)
		}
		cidOut, err := runComposeCmd(repoRoot, env, projectName, "ps", "-q", "postgres")
		if err != nil || strings.TrimSpace(cidOut) == "" {
			t.Fatalf("không lấy được container ID của postgres: %v (%s)", err, cidOut)
		}
		inspectOut, err := exec.Command("docker", "inspect", "--format", "{{.State.Health.Status}}", strings.TrimSpace(cidOut)).CombinedOutput()
		if err != nil || strings.TrimSpace(string(inspectOut)) != "healthy" {
			t.Fatalf("container postgres chưa healthy: err=%v status=%q", err, strings.TrimSpace(string(inspectOut)))
		}
		assertPostgresWireReachable(t, fmt.Sprintf("127.0.0.1:%d", port))

		sqlOut, err := runComposeCmd(repoRoot, env, projectName, "exec", "-T", "postgres", "psql", "-U", "dlatch_dev", "-d", "dlatch_dev", "-tAc", "SELECT 1;")
		if err != nil || strings.TrimSpace(sqlOut) != "1" {
			t.Fatalf("SELECT 1 thất bại: err=%v out=%q", err, sqlOut)
		}
		if out, err := runComposeCmd(repoRoot, env, projectName, "down", "--remove-orphans", "-v"); err != nil {
			t.Fatalf("docker compose down thất bại: %v\n%s", err, out)
		}
		psAfter, _ := runComposeCmd(repoRoot, env, projectName, "ps", "-q")
		if strings.TrimSpace(psAfter) != "" {
			t.Fatalf("còn container tồn dư sau down: %q", psAfter)
		}
		volOut, _ := exec.Command("docker", "volume", "ls", "--filter", "name=^dlatch_dev_smoke_dlatch_dev_pgdata$", "-q").CombinedOutput()
		if strings.TrimSpace(string(volOut)) != "" {
			t.Fatalf("còn volume tồn dư sau down -v: %q", string(volOut))
		}
	})
}

func assertPostgresWireReachable(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("không kết nối được TCP %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	// Gói tin SSLRequest 8 byte chuẩn của giao thức dây PostgreSQL.
	sslRequest := []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}
	if _, err := conn.Write(sslRequest); err != nil {
		t.Fatalf("gửi gói SSLRequest tới %s thất bại: %v", addr, err)
	}
	var resp [1]byte
	if _, err := conn.Read(resp[:]); err != nil {
		t.Fatalf("đọc phản hồi SSLRequest từ %s thất bại: %v", addr, err)
	}
	if resp[0] != 'N' && resp[0] != 'S' {
		t.Fatalf("phản hồi giao thức PostgreSQL tại %s không hợp lệ: %q", addr, resp[0])
	}
}

func pickFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("không lấy được cổng trống 127.0.0.1: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func runComposeCmd(repoRoot string, env []string, projectName string, subArgs ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	args := append([]string{"compose", "-f", "docker-compose.dev.yml", "--project-directory", ".", "-p", projectName}, subArgs...)
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Dir = repoRoot
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}
