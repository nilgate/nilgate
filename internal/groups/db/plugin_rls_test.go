package db

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/report"
)

func TestPluginRLS_TC029HonoQuietAndSupabaseFinalState(t *testing.T) {
	t.Run("kho Hono khong co RLS phat sinh 0 canh bao", func(t *testing.T) {
		repo := initRLSRawSQLRepo(t, false,
			"0000_init.sql", "CREATE TABLE public.users (id uuid PRIMARY KEY, note text DEFAULT 'ENABLE ROW LEVEL SECURITY');\n",
			"0001_pr.sql", "CREATE TABLE public.posts (id uuid PRIMARY KEY);\n",
			"",
		)
		rep := runHarmonyDiffEngine(t, repo)
		if rep.ExitCode != exitcode.Pass || len(filterRLSRules(rep.Findings)) != 0 {
			t.Fatalf("kho Hono phải PASS với 0 cảnh báo RLS, nhận exit=%d findings=%+v", rep.ExitCode, rep.Findings)
		}
	})

	t.Run("kho Supabase bat invoices thieu RLS va khong bao gia profiles thay policy", func(t *testing.T) {
		baseSQL := strings.Join([]string{
			"CREATE TABLE public.profiles (id uuid PRIMARY KEY);",
			"ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;",
			"CREATE POLICY profiles_v1 ON public.profiles FOR SELECT TO authenticated USING (auth.uid() = id);",
			"CREATE TABLE public.audit_logs (id uuid PRIMARY KEY);",
			"ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;",
			"CREATE POLICY audit_sel ON public.audit_logs FOR SELECT TO authenticated USING (auth.uid() = id);",
		}, "\n")
		prSQL := strings.Join([]string{
			"CREATE TABLE public.invoices (id uuid PRIMARY KEY);",
			"DROP POLICY profiles_v1 ON public.profiles;",
			"CREATE POLICY profiles_v2 ON public.profiles FOR SELECT TO authenticated USING (auth.uid() = id);",
			"DROP POLICY audit_sel ON public.audit_logs;",
		}, "\n")
		repo := initRLSRawSQLRepo(t, true, "0000_base.sql", baseSQL, "0001_pr.sql", prSQL, "")
		rep := runHarmonyDiffEngine(t, repo)
		rls := filterRLSRules(rep.Findings)
		if rep.ExitCode != exitcode.Fail || len(rls) != 2 {
			t.Fatalf("kỳ vọng exit 1 và đúng 2 findings RLS (invoices RLS-001 + audit_logs RLS-003), nhận exit=%d findings=%+v", rep.ExitCode, rls)
		}
		if rls[0].RuleID != "NG-DB-RLS-001" || rls[0].TargetObject.Table != "invoices" {
			t.Fatalf("finding 0 phải là NG-DB-RLS-001 trên invoices: %+v", rls[0])
		}
		if rls[1].RuleID != "NG-DB-RLS-003" || rls[1].Severity != report.SeverityWarning || rls[1].TargetObject.Table != "audit_logs" {
			t.Fatalf("finding 1 phải là NG-DB-RLS-003 warning trên audit_logs: %+v", rls[1])
		}
	})
}

func TestPluginRLS_TC030PermissiveRestrictiveAndPublicRead(t *testing.T) {
	t.Run("chi SELECT USING (1=1) ngoai publicReadTables tra info advisory va PASS ma 0", func(t *testing.T) {
		baseSQL := "CREATE TABLE public.posts (id uuid PRIMARY KEY);\nALTER TABLE public.posts ENABLE ROW LEVEL SECURITY;\nCREATE TABLE public.categories (id uuid PRIMARY KEY);\nALTER TABLE public.categories ENABLE ROW LEVEL SECURITY;\n"
		prSQL := strings.Join([]string{
			"CREATE POLICY cat_read ON public.categories FOR SELECT TO anon USING (true);",
			"CREATE POLICY posts_read ON public.posts FOR SELECT TO PUBLIC USING (1 = 1);",
		}, "\n")
		cfgYAML := "publicReadTables:\n        - categories\n"
		repo := initRLSRawSQLRepo(t, true, "0000_base.sql", baseSQL, "0001_pr.sql", prSQL, cfgYAML)
		rep := runHarmonyDiffEngine(t, repo)
		rls := filterRLSRules(rep.Findings)
		if rep.ExitCode != exitcode.Pass || len(rls) != 1 {
			t.Fatalf("SELECT info không được chặn mã 1 và categories phải 0 cảnh báo, nhận exit=%d findings=%+v", rep.ExitCode, rls)
		}
		if rls[0].RuleID != "NG-DB-RLS-002" || rls[0].Severity != report.SeverityInfo || rls[0].Mode != "advisory" {
			t.Fatalf("SELECT ngoài publicReadTables phải là NG-DB-RLS-002 info/advisory: %+v", rls[0])
		}
	})

	t.Run("dogfood-06: PERMISSIVE FOR ALL TO PUBLIC bi chan ma 1 va AS RESTRICTIVE 0 bao gia", func(t *testing.T) {
		baseSQL := "CREATE TABLE public.demo_orders (id uuid PRIMARY KEY, user_id uuid NOT NULL);\nALTER TABLE public.demo_orders ENABLE ROW LEVEL SECURITY;\n"
		prSQL := strings.Join([]string{
			`CREATE POLICY "restrict_demo_orders" ON "demo_orders" AS RESTRICTIVE FOR ALL TO anon USING (true);`,
			`CREATE POLICY "open_all_demo_orders" ON "demo_orders" AS PERMISSIVE FOR ALL TO PUBLIC USING (true) WITH CHECK (true);`,
		}, "\n")
		repo := initRLSRawSQLRepo(t, false, "0000_base.sql", baseSQL, "0003_rls_permissive_public.sql", prSQL, "")
		rep := runHarmonyDiffEngine(t, repo)
		rls := filterRLSRules(rep.Findings)
		if rep.ExitCode != exitcode.Fail || len(rls) != 1 {
			t.Fatalf("dogfood-06 phải FAIL mã 1 với đúng 1 finding NG-DB-RLS-002, nhận exit=%d findings=%+v", rep.ExitCode, rls)
		}
		if rls[0].RuleID != "NG-DB-RLS-002" || rls[0].Severity != report.SeverityError || rls[0].Mode != "blocking" {
			t.Fatalf("dogfood-06 finding không khớp kỳ vọng: %+v", rls[0])
		}
	})
}

func initRLSRawSQLRepo(t *testing.T, withSupabaseCfg bool, baseFile, baseSQL, prFile, prSQL, extraRLSYAML string) string {
	t.Helper()
	repo := initDBTestRepo(t)
	cfgContent := "version: \"0\"\ndefaultMode: blocking\ngroups:\n  db:\n    ormProfile: raw-sql\n    migrationsDir: sql\n    squawk:\n      enabled: false\n    rls:\n      mode: auto\n"
	if extraRLSYAML != "" {
		cfgContent += "      " + extraRLSYAML
	}
	writeDBFile(t, repo, "nilgate.yaml", cfgContent)
	if withSupabaseCfg {
		writeDBFile(t, repo, "supabase/config.toml", "project_id = \"demo\"\n")
	}
	writeDBFile(t, repo, filepath.Join("sql", baseFile), baseSQL)
	runDBGit(t, repo, "add", "-A")
	runDBGit(t, repo, "commit", "-m", "baseline")

	writeDBFile(t, repo, filepath.Join("sql", prFile), prSQL)
	return repo
}

func filterRLSRules(findings []report.Finding) []report.Finding {
	var out []report.Finding
	for _, f := range findings {
		if strings.HasPrefix(f.RuleID, "NG-DB-RLS-") {
			out = append(out, f)
		}
	}
	return out
}
