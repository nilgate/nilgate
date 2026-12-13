package infrastructure

import (
	"errors"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/domain"
	"github.com/nilgate/nilgate/internal/pgparse"
)

func TestExtractRLSEventsFromSQL_PolicyPermissiveRolesAndExprs(t *testing.T) {
	sqlText := strings.Join([]string{
		`CREATE TABLE public.orders (id uuid PRIMARY KEY);`,
		`CREATE TABLE public.orders_2026 PARTITION OF public.orders FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');`,
		`ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;`,
		`ALTER TABLE public.orders FORCE ROW LEVEL SECURITY;`,
		`CREATE POLICY p_default ON public.orders FOR ALL TO PUBLIC USING (true) WITH CHECK (1 = 1);`,
		`CREATE POLICY p_rest ON public.orders AS RESTRICTIVE FOR SELECT TO anon USING (true IS TRUE);`,
		`ALTER POLICY p_default ON public.orders TO authenticated USING (auth.uid() = id) WITH CHECK ('t'::bool);`,
		`ALTER POLICY p_default ON public.orders RENAME TO p_renamed;`,
		`DROP POLICY p_rest ON public.orders;`,
		`ALTER TABLE public.orders DISABLE ROW LEVEL SECURITY;`,
		`ALTER TABLE public.orders NO FORCE ROW LEVEL SECURITY;`,
		`ALTER TABLE public.orders SET SCHEMA archive;`,
		`ALTER TABLE archive.orders RENAME TO orders_old;`,
		`DROP TABLE archive.orders_old;`,
	}, "\n")

	events, err := ExtractRLSEventsFromSQL("drizzle/0001_rls.sql", sqlText)
	if err != nil {
		t.Fatalf("không mong đợi lỗi trích AST RLS: %v", err)
	}
	if len(events) != 14 {
		t.Fatalf("kỳ vọng đúng 14 sự kiện RLS, nhận %d: %+v", len(events), events)
	}
	if events[1].Kind != domain.EventCreateTable || !events[1].IsPartitionChild {
		t.Fatalf("PARTITION OF phải đặt IsPartitionChild=true: %+v", events[1])
	}
	if events[4].Kind != domain.EventCreatePolicy || events[4].Restrictive || events[4].Command != domain.CmdAll {
		t.Fatalf("CREATE POLICY mặc định phải là PERMISSIVE FOR ALL: %+v", events[4])
	}
	if len(events[4].Roles) != 1 || events[4].Roles[0] != "public" {
		t.Fatalf("TO PUBLIC phải chuẩn hóa thành [public], nhận %+v", events[4].Roles)
	}
	if domain.EvalPredicateConstant(events[4].UsingExpr) != domain.PredicateAlwaysTrue || domain.EvalPredicateConstant(events[4].WithCheckExpr) != domain.PredicateAlwaysTrue {
		t.Fatalf("UsingExpr/WithCheckExpr phải gấp hằng always_true: using=%q check=%q", events[4].UsingExpr, events[4].WithCheckExpr)
	}
	if !events[5].Restrictive || domain.EvalPredicateConstant(events[5].UsingExpr) != domain.PredicateAlwaysTrue {
		t.Fatalf("AS RESTRICTIVE và BooleanTest true IS TRUE không khớp: %+v", events[5])
	}
	if events[6].Kind != domain.EventAlterPolicy || !events[6].HasRolesUpdate || !events[6].HasUsingUpdate || !events[6].HasCheckUpdate {
		t.Fatalf("ALTER POLICY phải bật đủ cờ HasRolesUpdate/HasUsingUpdate/HasCheckUpdate: %+v", events[6])
	}
	if events[7].Kind != domain.EventRenamePolicy || events[7].PolicyName != "p_default" || events[7].NewPolicyName != "p_renamed" {
		t.Fatalf("RENAME POLICY không khớp: %+v", events[7])
	}
	if events[8].Kind != domain.EventDropPolicy || events[8].PolicyName != "p_rest" || events[8].Table != "orders" {
		t.Fatalf("DROP POLICY không khớp: %+v", events[8])
	}
	if events[11].Kind != domain.EventSetTableSchema || events[11].NewSchema != "archive" {
		t.Fatalf("SET SCHEMA không khớp: %+v", events[11])
	}
	if events[12].Kind != domain.EventRenameTable || events[12].NewTable != "orders_old" || events[13].Kind != domain.EventDropTable {
		t.Fatalf("RENAME/DROP TABLE không khớp: %+v %+v", events[12], events[13])
	}
}

func TestExtractRLSEventsFromSQL_ParseErrorZeroPII(t *testing.T) {
	pii := "SECRET_USER_EMAIL_7711@corp.internal"
	_, err := ExtractRLSEventsFromSQL("drizzle/broken.sql", "CREATE POLICY bad ON public.t USING ('"+pii+"'")
	if err == nil {
		t.Fatal("kỳ vọng trả lỗi parse khi SQL sai cú pháp")
	}
	var diag *pgparse.ParseDiagnostic
	if !errors.As(err, &diag) || diag.RuleID != pgparse.RuleIDParseError {
		t.Fatalf("kỳ vọng bọc qua ParseDiagnostic NG-DB-PARSE-001, nhận %T: %v", err, err)
	}
	if strings.Contains(err.Error(), pii) {
		t.Fatalf("vi phạm BR-012: rò chuỗi PII trong lỗi parse: %q", err.Error())
	}
}
