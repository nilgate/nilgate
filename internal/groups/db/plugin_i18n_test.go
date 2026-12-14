package db

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/exitcode"
	lockapp "github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/application"
	lockpres "github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/presentation"
	rlsapp "github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/application"
	rlspres "github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/presentation"
	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/report/i18n"
)

func TestPluginI18n_Stage1CatalogSyncWithRegisteredRules(t *testing.T) {
	registered := RegisteredRules()
	ids := i18n.Stage1RuleIDs()
	if len(ids) != 37 {
		t.Fatalf("kỳ vọng 37 quy tắc Stage 1, nhận %d", len(ids))
	}
	for _, id := range ids {
		if !registered[id] {
			t.Fatalf("mã quy tắc Stage 1 %s thiếu trong db.RegisteredRules()", id)
		}
	}
}

func TestPluginI18n_TC003FullStackENvsVIParity(t *testing.T) {
	repo := buildCompositeTC003Repo(t)
	enRep := runI18nDiffEngine(t, repo, "en")
	viRep := runI18nDiffEngine(t, repo, "vi")

	if enRep.PolicyDigest != viRep.PolicyDigest || enRep.ExitCode != viRep.ExitCode || enRep.Status != viRep.Status {
		t.Fatalf("TC-003 lệch siêu dữ liệu en vs vi: en=(%s,%d,%s) vi=(%s,%d,%s)",
			enRep.PolicyDigest, enRep.ExitCode, enRep.Status, viRep.PolicyDigest, viRep.ExitCode, viRep.Status)
	}
	if enRep.ExitCode != exitcode.Fail || len(enRep.Findings) != len(viRep.Findings) || len(enRep.Findings) < 6 {
		t.Fatalf("kỳ vọng FAIL với >= 6 findings khớp số lượng giữa en (%d) và vi (%d)", len(enRep.Findings), len(viRep.Findings))
	}

	seenRules := make(map[string]bool)
	for i := range enRep.Findings {
		ef, vf := enRep.Findings[i], viRep.Findings[i]
		seenRules[ef.RuleID] = true
		if ef.RuleID != vf.RuleID || ef.Severity != vf.Severity || ef.Mode != vf.Mode ||
			ef.DocsURL != vf.DocsURL || ef.Location != vf.Location || !reflect.DeepEqual(ef.TargetObject, vf.TargetObject) {
			t.Fatalf("TC-003 finding[%d] lệch siêu dữ liệu: en=%+v vi=%+v", i, ef, vf)
		}
		if ef.Message == vf.Message || ef.SafeFixHint == vf.SafeFixHint {
			t.Fatalf("TC-003 finding[%d] (%s) chưa dịch Message/SafeFixHint sang Tiếng Việt: en=%q vi=%q", i, ef.RuleID, ef.Message, vf.Message)
		}
	}
	for _, want := range []string{"NG-CORE-POL-001", "NG-CORE-SUP-001", "NG-DB-DRZ-002", "NG-DB-DRZ-003", "NG-DB-RLS-001", "NG-DB-RLS-002"} {
		if !seenRules[want] {
			t.Fatalf("PR tổng hợp TC-003 thiếu quy tắc %s; findings=%+v", want, enRep.Findings)
		}
	}
	if _, err := findRepoSquawkBinary(t); err == nil {
		if !seenRules["NG-DB-SQK-L01"] {
			t.Fatalf("khi máy có binary Squawk, PR tổng hợp TC-003 phải có thêm NG-DB-SQK-L01: %v", seenRules)
		}
	}
}

func TestPluginI18n_IncompleteReasonsLocalizedVI(t *testing.T) {
	lockOut := lockpres.MapLockLinterOutput("vi", lockapp.RunLockLinterOutput{
		Incomplete:       true,
		IncompleteReason: "auxiliary lock-linter binary (squawk v2.75.0) is missing",
	})
	if !lockOut.Incomplete || strings.Contains(lockOut.IncompleteReason, "is missing") {
		t.Fatalf("IncompleteReason lock-linter bản vi phải là Tiếng Việt, nhận %q", lockOut.IncompleteReason)
	}

	rlsOut := rlspres.MapRLSOutput("vi", rlsapp.EvaluateRLSOutput{
		Incomplete:       true,
		IncompleteReason: "rls activation check failed (SQL parse or repository read error)",
	})
	if !rlsOut.Incomplete || strings.Contains(rlsOut.IncompleteReason, "failed") {
		t.Fatalf("IncompleteReason rls-guard bản vi phải là Tiếng Việt, nhận %q", rlsOut.IncompleteReason)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := New().Run(ctx, engine.RunRequest{Lang: "vi"})
	if !res.Incomplete || strings.Contains(res.IncompleteReason, "cancelled") {
		t.Fatalf("lý do hủy nhóm db bản vi phải là Tiếng Việt, nhận %q", res.IncompleteReason)
	}
}

func buildCompositeTC003Repo(t *testing.T) string {
	t.Helper()
	repo := initDBTestRepo(t)
	squawkEnabled := "false"
	if _, err := findRepoSquawkBinary(t); err == nil {
		squawkEnabled = "true"
	}
	writeDBFile(t, repo, "nilgate.yaml", "version: \"0\"\ndefaultMode: blocking\ngroups:\n  db:\n    migrationsDir: drizzle\n    squawk:\n      enabled: "+squawkEnabled+"\n    rls:\n      mode: auto\n")
	writeDBFile(t, repo, "supabase/config.toml", "project_id = \"tc003\"\n")
	writeDBFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_base","breakpoints":true}]}`)
	writeDBFile(t, repo, "drizzle/meta/0000_snapshot.json", `{"id":"s0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql","tables":{"public.orders":{"name":"orders","schema":"public","columns":{"id":{"name":"id","type":"uuid","primaryKey":true,"notNull":true}}}}}`)
	writeDBFile(t, repo, "drizzle/0000_base.sql", "CREATE TABLE public.orders (id uuid PRIMARY KEY);\nALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;\n")
	runDBGit(t, repo, "add", "-A")
	runDBGit(t, repo, "commit", "-m", "baseline tc003")

	// PR sửa nilgate.yaml (NG-CORE-POL-001) + thêm migration có SUP-001, DRZ-002, DRZ-003, SQK-L01/R03, RLS-001, RLS-002
	writeDBFile(t, repo, "nilgate.yaml", "version: \"0\"\ndefaultMode: advisory\ngroups:\n  db:\n    migrationsDir: drizzle\n    squawk:\n      enabled: "+squawkEnabled+"\n    rls:\n      mode: auto\n")
	writeDBFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_base","breakpoints":true},{"idx":1,"version":"7","when":2,"tag":"0001_pr","breakpoints":true}]}`)
	writeDBFile(t, repo, "drizzle/meta/0001_snapshot.json", `{"id":"s1","prevId":"s0","version":"7","dialect":"postgresql","tables":{"public.orders":{"name":"orders","schema":"public","columns":{"id":{"name":"id","type":"uuid","primaryKey":true,"notNull":true}}}}}`)
	prSQL := strings.Join([]string{
		`-- nilgate-ignore: NG-DB-FAKE-999 reason="test"`,
		"ALTER TABLE public.orders ADD COLUMN note text NOT NULL;",
		"CREATE INDEX CONCURRENTLY idx_orders_id ON public.orders (id);",
		"CREATE TABLE public.invoices (id uuid PRIMARY KEY);",
		"CREATE POLICY open_all ON public.orders FOR ALL TO anon USING (true);",
	}, "\n")
	writeDBFile(t, repo, "drizzle/0001_pr.sql", prSQL)
	return repo
}

func runI18nDiffEngine(t *testing.T, repoDir, lang string) *report.EvidenceReport {
	t.Helper()
	eng := engine.New()
	eng.Register(New())
	rep, err := eng.Execute(context.Background(), engine.Options{
		WorkDir: repoDir, ConfigPath: "nilgate.yaml", TrustedBaseRef: "main", DiffBaseRef: "main",
		Groups: []string{"db"}, RegisteredRules: RegisteredRules(), CommentScanner: CommentScanner(), Lang: lang,
	})
	if err != nil {
		t.Fatalf("engine.Execute(lang=%s) thất bại: %v", lang, err)
	}
	return rep
}
