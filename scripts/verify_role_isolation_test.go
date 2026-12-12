package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCatalogRoleSQLContract(t *testing.T) {
	repoRoot := filepath.Clean("..")
	t.Run("deploy/sql/init_catalog_ro.sql đầy đủ tối thiểu quyền, 4 GUC, không hardcode mật khẩu hay quyền rộng", func(t *testing.T) {
		assertInitCatalogROContract(t, repoRoot)
	})
	t.Run("deploy/sql/verify_role_isolation.sql kiểm đủ pg_roles, 4 GUC, pg_class, pg_statistic, pg_stats và read_only", func(t *testing.T) {
		assertVerifyRoleIsolationContract(t, repoRoot)
	})
}

func assertInitCatalogROContract(t *testing.T, repoRoot string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "sql", "init_catalog_ro.sql"))
	if err != nil {
		t.Fatalf("không đọc được deploy/sql/init_catalog_ro.sql: %v", err)
	}
	text := string(raw)
	required := []string{
		`\set ON_ERROR_STOP on`, `:'dlatch_catalog_ro_password'`, `\if :password_length_ok`,
		"NOSUPERUSER", "NOCREATEDB", "NOCREATEROLE", "NOREPLICATION", "NOBYPASSRLS", "NOINHERIT", "CONNECTION LIMIT 2",
		"default_transaction_read_only = on", "statement_timeout = '10s'", "lock_timeout = '2s'", "idle_in_transaction_session_timeout = '15s'",
		"pg_auth_members", "ALL ROUTINES IN SCHEMA", "pg_catalog.pg_statistic",
	}
	for _, want := range required {
		if !strings.Contains(text, want) {
			t.Fatalf("init_catalog_ro.sql thiếu cấu hình bắt buộc %q", want)
		}
	}
	upper := strings.ToUpper(text)
	for _, forbidden := range []string{"PG_READ_ALL_DATA", "PG_READ_ALL_STATS", "WITH SUPERUSER", "PASSWORD '", "1 / 0"} {
		if strings.Contains(upper, forbidden) {
			t.Fatalf("init_catalog_ro.sql cấm chứa %q", forbidden)
		}
	}
}

func assertVerifyRoleIsolationContract(t *testing.T, repoRoot string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "sql", "verify_role_isolation.sql"))
	if err != nil {
		t.Fatalf("không đọc được deploy/sql/verify_role_isolation.sql: %v", err)
	}
	text := string(raw)
	required := []string{
		`\set ON_ERROR_STOP on`, "current_user", "pg_roles",
		"default_transaction_read_only", "statement_timeout", "lock_timeout", "idle_in_transaction_session_timeout",
		"pg_class", "pg_stat_all_tables", "pg_attrdef", "pg_policy", "pg_total_relation_size",
		"pg_statistic", "pg_stats", "has_schema_privilege", "has_table_privilege", "has_any_column_privilege", "has_sequence_privilege",
		"insufficient_privilege", "read_only_sql_transaction",
	}
	for _, want := range required {
		if !strings.Contains(text, want) {
			t.Fatalf("verify_role_isolation.sql thiếu kiểm tra bắt buộc %q", want)
		}
	}
	if strings.Contains(strings.ToUpper(text), "SET ROLE") {
		t.Fatalf("verify_role_isolation.sql phải chạy dưới kết nối trực tiếp dlatch_catalog_ro, không dùng SET ROLE")
	}
}

func TestCatalogRoleIsolationLivePG16(t *testing.T) {
	if os.Getenv("DLATCH_RUN_DOCKER_SMOKE") != "1" {
		t.Skip("bỏ qua kiểm thử PG 16 Docker; đặt DLATCH_RUN_DOCKER_SMOKE=1 để chạy")
	}
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("không phân giải được gốc kho: %v", err)
	}
	port := pickFreeLoopbackPort(t)
	projectName := "dlatch_role_smoke"
	env := append(os.Environ(), fmt.Sprintf("DLATCH_DEV_PG_PORT=%d", port), "POSTGRES_USER=dlatch_dev", "POSTGRES_PASSWORD=dlatch_dev_local_only", "POSTGRES_DB=dlatch_dev")

	t.Cleanup(func() {
		_, _ = runComposeCmd(repoRoot, env, projectName, "down", "--remove-orphans", "-v")
	})

	t.Run("idempotent init_catalog_ro.sql 2 lần, verify_role_isolation.sql PASS dưới dlatch_catalog_ro và FAIL khi rò quyền SELECT", func(t *testing.T) {
		if out, err := runComposeCmd(repoRoot, env, projectName, "up", "-d", "--wait"); err != nil {
			t.Fatalf("khởi chạy PG 16 thất bại: %v\n%s", err, out)
		}
		seedSyntheticBusinessTables(t, repoRoot, env, projectName)
		runInitCatalogROTwice(t, repoRoot, env, projectName)

		// Ca dương: kết nối trực tiếp bằng dlatch_catalog_ro chạy verify_role_isolation.sql -> PASS 100%.
		verifySQL := readRepoSQLFile(t, repoRoot, "deploy/sql/verify_role_isolation.sql")
		if out, err := runPsqlAsUser(repoRoot, env, projectName, "dlatch_catalog_ro", "synth_ro_pass_local", verifySQL); err != nil {
			t.Fatalf("verify_role_isolation.sql phải PASS trên cấu hình chuẩn: %v\n%s", err, out)
		}

		// Ca âm: cố tình cấp SELECT trên 1 bảng -> verify_role_isolation.sql BẮT BUỘC phải FAIL (chống pass giả).
		leakSQL := "GRANT SELECT ON TABLE public.synth_orders TO dlatch_catalog_ro;"
		if out, err := runPsqlAsUser(repoRoot, env, projectName, "dlatch_dev", "dlatch_dev_local_only", leakSQL); err != nil {
			t.Fatalf("cấp quyền rò rỉ thử nghiệm thất bại: %v\n%s", err, out)
		}
		if out, err := runPsqlAsUser(repoRoot, env, projectName, "dlatch_catalog_ro", "synth_ro_pass_local", verifySQL); err == nil {
			t.Fatalf("verify_role_isolation.sql phải FAIL khi dlatch_catalog_ro bị cấp SELECT, nhận PASS:\n%s", out)
		}

		if out, err := runComposeCmd(repoRoot, env, projectName, "down", "--remove-orphans", "-v"); err != nil {
			t.Fatalf("dọn container thất bại: %v\n%s", err, out)
		}
		assertZeroSmokeResidue(t, repoRoot, env, projectName)
	})
}

func seedSyntheticBusinessTables(t *testing.T, repoRoot string, env []string, projectName string) {
	t.Helper()
	seedSQL := `
CREATE SCHEMA IF NOT EXISTS app;
CREATE TABLE public.synth_orders (id serial PRIMARY KEY, email text NOT NULL);
CREATE TABLE app.synth_invoices (id serial PRIMARY KEY, total_vnd bigint NOT NULL);
INSERT INTO public.synth_orders (email) VALUES ('synth_01@test.example.invalid');
INSERT INTO app.synth_invoices (total_vnd) VALUES (100000);
ANALYZE public.synth_orders;
ANALYZE app.synth_invoices;
`
	if out, err := runPsqlAsUser(repoRoot, env, projectName, "dlatch_dev", "dlatch_dev_local_only", seedSQL); err != nil {
		t.Fatalf("tạo bảng tổng hợp thất bại: %v\n%s", err, out)
	}
}

func runInitCatalogROTwice(t *testing.T, repoRoot string, env []string, projectName string) {
	t.Helper()
	initSQL := readRepoSQLFile(t, repoRoot, "deploy/sql/init_catalog_ro.sql")
	// Kiểm tra mật khẩu < 12 ký tự bị từ chối sạch bởi \if mà không phát sinh lỗi SQL server.
	if out, err := runPsqlAsUser(repoRoot, env, projectName, "dlatch_dev", "dlatch_dev_local_only", initSQL, "-v", "dlatch_catalog_ro_password=short_pass"); err == nil {
		t.Fatalf("init_catalog_ro.sql phải từ chối mật khẩu < 12 ký tự, nhận PASS:\n%s", out)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		out, err := runPsqlAsUser(repoRoot, env, projectName, "dlatch_dev", "dlatch_dev_local_only", initSQL, "-v", "dlatch_catalog_ro_password=synth_ro_pass_local")
		if err != nil {
			t.Fatalf("init_catalog_ro.sql lần %d thất bại: %v\n%s", attempt, err, out)
		}
	}
}

func readRepoSQLFile(t *testing.T, repoRoot, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("đọc %s thất bại: %v", rel, err)
	}
	return string(raw)
}

func runPsqlAsUser(repoRoot string, env []string, projectName, user, pass, sqlInput string, extraArgs ...string) (string, error) {
	args := []string{
		"compose", "-f", "docker-compose.dev.yml", "--project-directory", ".", "-p", projectName,
		"exec", "-T", "-e", "PGPASSWORD=" + pass, "postgres",
		"psql", "-h", "127.0.0.1", "-U", user, "-d", "dlatch_dev", "-v", "ON_ERROR_STOP=1",
	}
	args = append(args, extraArgs...)
	cmd := exec.Command("docker", args...)
	cmd.Dir = repoRoot
	cmd.Env = env
	cmd.Stdin = strings.NewReader(sqlInput)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func assertZeroSmokeResidue(t *testing.T, repoRoot string, env []string, projectName string) {
	t.Helper()
	psAfter, _ := runComposeCmd(repoRoot, env, projectName, "ps", "-q")
	if strings.TrimSpace(psAfter) != "" {
		t.Fatalf("còn container tồn dư sau down: %q", psAfter)
	}
	volFilter := fmt.Sprintf("name=^%s_dlatch_dev_pgdata$", projectName)
	volOut, _ := exec.Command("docker", "volume", "ls", "--filter", volFilter, "-q").CombinedOutput()
	if strings.TrimSpace(string(volOut)) != "" {
		t.Fatalf("còn volume tồn dư sau down -v: %q", string(volOut))
	}
}
