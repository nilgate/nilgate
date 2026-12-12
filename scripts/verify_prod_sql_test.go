package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProdCatalogRoleSQLContract(t *testing.T) {
	t.Run("deploy/sql/verify_prod_catalog_ro.sql kiểm đủ 9 lớp cách ly và lớp 10 cách ly cụm toni <-> toni-sit", func(t *testing.T) {
		repoRoot := filepath.Clean("..")
		raw, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "sql", "verify_prod_catalog_ro.sql"))
		if err != nil {
			t.Fatalf("không đọc được deploy/sql/verify_prod_catalog_ro.sql: %v", err)
		}
		text := string(raw)
		required := []string{
			`\set ON_ERROR_STOP on`,
			"current_user",
			"pg_roles",
			"pg_auth_members",
			"default_transaction_read_only",
			"statement_timeout",
			"lock_timeout",
			"idle_in_transaction_session_timeout",
			"pg_class",
			"pg_stat_all_tables",
			"pg_attrdef",
			"pg_policy",
			"pg_total_relation_size",
			"pg_statistic",
			"pg_stats",
			"has_schema_privilege",
			"has_table_privilege",
			"has_any_column_privilege",
			"has_sequence_privilege",
			"read_only_sql_transaction",
			"pg_extension",
			"dblink",
			"postgres_fdw",
			"pg_foreign_data_wrapper",
			"pg_foreign_server",
			"pg_subscription",
			"pg_stat_subscription",
		}
		for _, want := range required {
			if !strings.Contains(text, want) {
				t.Fatalf("verify_prod_catalog_ro.sql thiếu kiểm tra bắt buộc %q", want)
			}
		}
		if strings.Contains(strings.ToUpper(text), "SET ROLE") {
			t.Fatalf("verify_prod_catalog_ro.sql không được dùng SET ROLE")
		}
	})
}

func TestProdCatalogRoleIsolationLivePG16(t *testing.T) {
	if os.Getenv("DLATCH_RUN_DOCKER_SMOKE") != "1" {
		t.Skip("bỏ qua kiểm thử PG 16 Docker; đặt DLATCH_RUN_DOCKER_SMOKE=1 để chạy")
	}
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("không phân giải được gốc kho: %v", err)
	}
	port := pickFreeLoopbackPort(t)
	projectName := "dlatch_prod_role_smoke"
	env := append(os.Environ(), fmt.Sprintf("DLATCH_DEV_PG_PORT=%d", port), "POSTGRES_USER=dlatch_dev", "POSTGRES_PASSWORD=dlatch_dev_local_only", "POSTGRES_DB=dlatch_dev")

	t.Cleanup(func() {
		_, _ = runComposeCmd(repoRoot, env, projectName, "down", "--remove-orphans", "-v")
	})

	t.Run("verify_prod_catalog_ro.sql PASS khi sạch và FAIL khi cố tình cài postgres_fdw (cách ly cụm)", func(t *testing.T) {
		if out, err := runComposeCmd(repoRoot, env, projectName, "up", "-d", "--wait"); err != nil {
			t.Fatalf("khởi chạy PG 16 thất bại: %v\n%s", err, out)
		}
		seedSyntheticBusinessTables(t, repoRoot, env, projectName)
		runInitCatalogROTwice(t, repoRoot, env, projectName)

		verifyProdSQL := readRepoSQLFile(t, repoRoot, "deploy/sql/verify_prod_catalog_ro.sql")
		if out, err := runPsqlAsUser(repoRoot, env, projectName, "dlatch_catalog_ro", "synth_ro_pass_local", verifyProdSQL); err != nil {
			t.Fatalf("verify_prod_catalog_ro.sql phải PASS trên cụm sạch: %v\n%s", err, out)
		}

		// Ca âm: cố tình cài postgres_fdw -> lớp kiểm cách ly toni <-> toni-sit phải FAIL!
		if out, err := runPsqlAsUser(repoRoot, env, projectName, "dlatch_dev", "dlatch_dev_local_only", "CREATE EXTENSION postgres_fdw;"); err != nil {
			t.Fatalf("cài postgres_fdw thử nghiệm thất bại: %v\n%s", err, out)
		}
		if out, err := runPsqlAsUser(repoRoot, env, projectName, "dlatch_catalog_ro", "synth_ro_pass_local", verifyProdSQL); err == nil {
			t.Fatalf("verify_prod_catalog_ro.sql phải FAIL khi có extension postgres_fdw, nhận PASS:\n%s", out)
		}

		if out, err := runComposeCmd(repoRoot, env, projectName, "down", "--remove-orphans", "-v"); err != nil {
			t.Fatalf("dọn container thất bại: %v\n%s", err, out)
		}
		assertZeroSmokeResidue(t, repoRoot, env, projectName)
	})
}
