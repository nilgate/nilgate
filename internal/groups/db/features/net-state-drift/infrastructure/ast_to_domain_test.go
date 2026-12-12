package infrastructure

import (
	"slices"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
	"github.com/nilgate/nilgate/internal/pgparse"
	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

const tc020SnapshotJSONFixture = `{
	"version": "7", "dialect": "postgresql",
	"enums": {"public.OrderStatus": {"name": "OrderStatus", "schema": "public", "values": ["draft", "paid"]}},
	"tables": {
		"public.orgs": {"name": "orgs", "schema": "public", "columns": {"id": {"name": "id", "type": "bigint", "primaryKey": true, "notNull": true}}},
		"public.users": {
			"name": "users", "schema": "public",
			"columns": {
				"id": {"name": "id", "type": "serial", "primaryKey": true, "notNull": true},
				"org_id": {"name": "org_id", "type": "bigint", "notNull": true},
				"phone": {"name": "phone", "type": "varchar(20)", "notNull": true, "default": "'guest'"},
				"status": {"name": "status", "type": "OrderStatus", "typeSchema": "public", "notNull": true, "default": "'draft'"}
			},
			"foreignKeys": {"users_org_fk": {"name": "users_org_fk", "tableFrom": "users", "tableTo": "orgs", "schemaTo": "public", "columnsFrom": ["org_id"], "columnsTo": ["id"], "onDelete": "cascade", "onUpdate": "no action"}},
			"indexes": {"idx_users_phone": {"name": "idx_users_phone", "isUnique": false, "method": "btree", "where": "phone IS NOT NULL", "columns": [{"expression": "phone", "isExpression": false, "asc": true, "nulls": "last"}]}}
		}
	}
}`

func TestASTToDomain_TC020WithOutOfBandDirAndSnapshotMatch(t *testing.T) {
	t.Run("TC-020: SQL thật có statement-breakpoint + outOfBandDir khớp 100% snapshot với đúng 2 CoverageGap", func(t *testing.T) {
		mainSQL := SQLSourceFile{
			Path: "drizzle/0001_users.sql",
			Content: `SET lock_timeout = '2s';
CREATE TYPE "OrderStatus" AS ENUM ('draft', 'paid');
--> statement-breakpoint
CREATE TABLE "orgs" (
	"id" bigint PRIMARY KEY NOT NULL
);
--> statement-breakpoint
CREATE TABLE "users" (
	"id" serial PRIMARY KEY NOT NULL,
	"org_id" bigint NOT NULL,
	"phone" varchar(20) NOT NULL DEFAULT 'guest',
	"status" "OrderStatus" NOT NULL DEFAULT 'draft'
);
--> statement-breakpoint
ALTER TABLE "users" ADD CONSTRAINT "users_org_fk" FOREIGN KEY ("org_id") REFERENCES "public"."orgs"("id") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
CREATE TRIGGER trg_users_audit AFTER INSERT ON "users" FOR EACH ROW EXECUTE FUNCTION fn_noop();
UPDATE "users" SET "phone" = '000' WHERE "phone" IS NULL;`,
		}
		oobSQL := SQLSourceFile{
			Path:    "drizzle/out-of-band/0001_idx_users_phone.sql",
			Content: `CREATE INDEX CONCURRENTLY "idx_users_phone" ON "users" USING btree ("phone") WHERE ("phone" IS NOT NULL);`,
		}

		merged := MergeSQLAndOutOfBandInputs([]SQLSourceFile{mainSQL}, []SQLSourceFile{oobSQL})
		if merged.ParseDiag != nil {
			t.Fatalf("SQL hợp lệ không được lỗi parse: %+v", merged.ParseDiag)
		}
		evalRes, err := domain.EvaluateClassifiedStatements(domain.NewSchemaModel(), merged.Inputs)
		if err != nil || evalRes.Incomplete {
			t.Fatalf("EvaluateClassifiedStatements thất bại hoặc INCOMPLETE: res=%+v err=%v", evalRes, err)
		}
		target, err := MapDrizzleSnapshotToSchema([]byte(tc020SnapshotJSONFixture), "drizzle/meta/0001_snapshot.json")
		if err != nil {
			t.Fatalf("MapDrizzleSnapshotToSchema thất bại: %v", err)
		}
		if diff := domain.ProjectAndDiff(evalRes.FinalState, target); !diff.Match || len(diff.Items) != 0 {
			t.Fatalf("TC-020 phải khớp 100%% giữa SQL+outOfBandDir và snapshot, phát hiện lệch: %+v", diff.Items)
		}
		gotGaps := make([]string, len(evalRes.CoverageGaps))
		for i, g := range evalRes.CoverageGaps {
			gotGaps[i] = g.Construct
		}
		if !slices.Equal(gotGaps, []string{"trigger", "dml_backfill"}) {
			t.Fatalf("CoverageGaps không khớp: nhận %v, kỳ vọng [trigger dml_backfill]", gotGaps)
		}
	})
}

func TestASTToDomain_TC021DynamicAndUnsupportedStmts(t *testing.T) {
	t.Run("TC-021: DO $$ EXECUTE $$, CREATE TABLE AS/LIKE và ATTACH PARTITION trả Incomplete=true", func(t *testing.T) {
		cases := []struct {
			sql  string
			want string
		}{
			{`DO $$ BEGIN EXECUTE 'ALTER TABLE users DROP COLUMN phone'; END $$;`, "do_block"},
			{`CREATE TABLE t2 AS SELECT 1 AS id;`, "create_table_as"},
			{`CREATE TABLE t3 (LIKE users);`, "create_table_derived"},
			{`ALTER TABLE events ATTACH PARTITION events_2026 FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');`, "unsupported_alter_table"},
		}
		for _, tc := range cases {
			conv := ConvertSQLToDomainInputs(SQLSourceFile{Path: "drizzle/0002.sql", Content: tc.sql})
			if conv.ParseDiag != nil {
				t.Fatalf("SQL hợp lệ %s không được lỗi parse: %+v", tc.sql, conv.ParseDiag)
			}
			res, err := domain.EvaluateClassifiedStatements(domain.NewSchemaModel(), conv.Inputs)
			if err != nil || !res.Incomplete || len(res.DynamicIssues) != 1 || res.DynamicIssues[0].Construct != tc.want {
				t.Fatalf("SQL %q phải trả Incomplete với construct=%q: res=%+v err=%v", tc.sql, tc.want, res, err)
			}
		}
	})
}

func TestASTToDomain_AlterRenameDropEnumAndExpressionIndex(t *testing.T) {
	t.Run("xử lý đúng RenameStmt (table/column/constraint/index), SET SCHEMA, DROP INDEX, ALTER ENUM và expression index", func(t *testing.T) {
		sql := `
CREATE TYPE status_t AS ENUM ('draft', 'done');
ALTER TYPE status_t ADD VALUE IF NOT EXISTS 'review' AFTER 'draft';
CREATE TABLE users (
	id bigint PRIMARY KEY,
	email text NOT NULL,
	CONSTRAINT uq_email UNIQUE (email)
);
CREATE INDEX idx_lower_email ON users (lower(email));
ALTER TABLE users RENAME COLUMN email TO contact_email;
ALTER TABLE users RENAME CONSTRAINT uq_email TO uq_contact_email;
ALTER INDEX idx_lower_email RENAME TO idx_lower_contact;
ALTER TABLE users RENAME TO members;
ALTER TABLE members SET SCHEMA app;
DROP INDEX CONCURRENTLY IF EXISTS app.idx_lower_contact;
`
		conv := ConvertSQLToDomainInputs(SQLSourceFile{Path: "drizzle/0003.sql", Content: sql})
		if conv.ParseDiag != nil {
			t.Fatalf("parse thất bại: %+v", conv.ParseDiag)
		}
		res, err := domain.EvaluateClassifiedStatements(domain.NewSchemaModel(), conv.Inputs)
		if err != nil || res.Incomplete {
			t.Fatalf("chạy chuỗi ALTER/RENAME/DROP thất bại: res=%+v err=%v", res, err)
		}
		if !slices.Equal(res.FinalState.Enums["public.status_t"].Values, []string{"draft", "review", "done"}) {
			t.Fatalf("ENUM sau ALTER ADD VALUE AFTER sai: %v", res.FinalState.Enums["public.status_t"].Values)
		}
		tbl := res.FinalState.Tables["app.members"]
		if tbl == nil || tbl.Columns["contact_email"] == nil || tbl.UniqueConstraints["uq_contact_email"] == nil || len(tbl.Indexes) != 0 {
			t.Fatalf("trạng thái bảng app.members sau RENAME/SET SCHEMA/DROP INDEX sai: %+v", tbl)
		}
	})
}

func TestASTToDomain_ParseErrorZeroPIILeak(t *testing.T) {
	t.Run("lỗi cú pháp SQL chứa bẫy PII trả ParseDiagnostic NG-DB-PARSE-001 với 0 byte rò rỉ", func(t *testing.T) {
		bundle := synthetic.NewGenerator(42).BuildTrapBundle()
		badSQL := "CREATE TABLE broken (id int DEFAULT '" + bundle.CCCD + " " + bundle.DSN + "' SYNTAX_ERR;"
		res := ConvertSQLToDomainInputs(SQLSourceFile{Path: "drizzle/bad.sql", Content: badSQL})
		if res.ParseDiag == nil || res.ParseDiag.RuleID != pgparse.RuleIDParseError || !res.ParseDiag.Incomplete {
			t.Fatalf("SQL lỗi cú pháp phải trả ParseDiagnostic NG-DB-PARSE-001 + Incomplete: %+v", res)
		}
		joined := res.ParseDiag.File + "|" + string(res.ParseDiag.Category) + "|" + res.ParseDiag.RuleID
		if strings.Contains(joined, bundle.CCCD) || strings.Contains(joined, bundle.DSN) {
			t.Fatalf("rò rỉ PII trong ParseDiagnostic: %+v", res.ParseDiag)
		}
	})
}

func TestASTToDomain_AlterColumnVariantsAndOutOfModelCatalog(t *testing.T) {
	t.Run("phủ đầy đủ ALTER COLUMN, RLS, VALIDATE CONSTRAINT, CHECK gap, DROP TABLE/TYPE và biểu thức PG", func(t *testing.T) {
		sql := `
BEGIN;
CREATE TYPE role_t AS ENUM ('user', 'admin');
CREATE TABLE items (
	id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	code varchar(16) NOT NULL DEFAULT 'init'::varchar,
	tags text[] DEFAULT ARRAY['a', 'b'],
	created_at timestamptz DEFAULT CURRENT_TIMESTAMP,
	note text DEFAULT coalesce(NULL, 'ok'),
	CHECK (code <> '')
);
ALTER TABLE items ADD COLUMN price numeric(10, 2) NOT NULL DEFAULT 0;
ALTER TABLE items ALTER COLUMN price TYPE bigint;
ALTER TABLE items ALTER COLUMN price DROP NOT NULL;
ALTER TABLE items ALTER COLUMN price SET NOT NULL;
ALTER TABLE items ALTER COLUMN price DROP DEFAULT;
ALTER TABLE items ALTER COLUMN price SET DEFAULT 42;
ALTER TABLE items ENABLE ROW LEVEL SECURITY;
ALTER TABLE items VALIDATE CONSTRAINT items_pkey;
CREATE FUNCTION fn_x() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;
CREATE VIEW v_items AS SELECT id FROM items;
COMMENT ON TABLE items IS 'catalog';
GRANT SELECT ON items TO PUBLIC;
CREATE POLICY p_items ON items FOR SELECT USING (true);
ALTER TABLE items DROP COLUMN note;
DROP TABLE items CASCADE;
DROP TYPE role_t;
COMMIT;
`
		conv := ConvertSQLToDomainInputs(SQLSourceFile{Path: "drizzle/0004.sql", Content: sql})
		if conv.ParseDiag != nil {
			t.Fatalf("parse thất bại: %+v", conv.ParseDiag)
		}
		res, err := domain.EvaluateClassifiedStatements(domain.NewSchemaModel(), conv.Inputs)
		if err != nil || res.Incomplete || len(res.FinalState.Tables) != 0 || len(res.FinalState.Enums) != 0 {
			t.Fatalf("chuỗi đầy đủ phải hoàn tất sạch: res=%+v err=%v", res, err)
		}
		if len(res.CoverageGaps) < 6 {
			t.Fatalf("phải thu đủ CoverageGaps (check, rls, function, view, comment, grant, policy): %+v", res.CoverageGaps)
		}
	})
}
