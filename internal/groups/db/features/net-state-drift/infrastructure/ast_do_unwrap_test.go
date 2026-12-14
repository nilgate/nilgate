package infrastructure

import (
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
)

func TestASTDoUnwrap_StaticDrizzleVsDynamicExecute(t *testing.T) {
	t.Run("go vo an toan mau tinh Drizzle Kit v0 CREATE TYPE va ADD CONSTRAINT", func(t *testing.T) {
		sql := `
DO $$ BEGIN
 CREATE TYPE "public"."user_role" AS ENUM('ADMIN', 'MANAGER');
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "orders" ADD CONSTRAINT "orders_user_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id");
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
`
		res := ConvertSQLToDomainInputs(SQLSourceFile{Path: "drizzle/0000_init.sql", Content: sql})
		if res.ParseDiag != nil || len(res.Inputs) != 2 {
			t.Fatalf("kỳ vọng gỡ vỏ thành công 2 lệnh DDL tĩnh, nhận diag=%v inputs=%+v", res.ParseDiag, res.Inputs)
		}
		if _, ok := res.Inputs[0].Stmt.(domain.CreateEnumStmt); !ok {
			t.Fatalf("lệnh 0 phải là CreateEnumStmt, nhận %+v", res.Inputs[0])
		}
		if _, ok := res.Inputs[1].Stmt.(domain.AlterTableStmt); !ok {
			t.Fatalf("lệnh 1 phải là AlterTableStmt, nhận %+v", res.Inputs[1])
		}
	})

	t.Run("TC-021 va dogfood-08: khoi DO chua EXECUTE hoac IF bat buoc giu nguyen Lop U DoStmt", func(t *testing.T) {
		dynamicCases := []string{
			`DO $$ BEGIN EXECUTE 'ALTER TABLE demo_orders ADD COLUMN dyn_' || 'col text'; END $$;`,
			`DO $$ BEGIN EXECUTE 'CREATE TYPE x AS ENUM (''a'')'; EXCEPTION WHEN duplicate_object THEN null; END $$;`,
			`DO $$ BEGIN IF to_regclass('public.t') IS NULL THEN CREATE TABLE public.t (id int); END IF; END $$;`,
		}
		for _, sql := range dynamicCases {
			res := ConvertSQLToDomainInputs(SQLSourceFile{Path: "drizzle/dyn.sql", Content: sql})
			if res.ParseDiag != nil || len(res.Inputs) != 1 || res.Inputs[0].RawTag != "DoStmt" || res.Inputs[0].Stmt != nil {
				t.Fatalf("khối DO động bắt buộc giữ nguyên Lớp U DoStmt (INCOMPLETE), sql=%q nhận %+v", sql, res.Inputs)
			}
		}
	})
}

func TestASTIndex_CamelCaseWhereAndInlineOpClass(t *testing.T) {
	t.Run("bao toan ngoac kep dinh danh camelCase va tach opclass noi tuyen tren chi muc OSS", func(t *testing.T) {
		sql := `
CREATE INDEX "idx_users_active" ON "users" USING btree ("email") WHERE "isDeleted" = false;
CREATE INDEX "assets_tags_idx" ON "assets" USING gin ("tags" jsonb_path_ops);
`
		res := ConvertSQLToDomainInputs(SQLSourceFile{Path: "drizzle/0001_idx.sql", Content: sql})
		if res.ParseDiag != nil || len(res.Inputs) != 2 {
			t.Fatalf("parse index OSS thất bại: diag=%v inputs=%+v", res.ParseDiag, res.Inputs)
		}
		idx0 := res.Inputs[0].Stmt.(domain.CreateIndexStmt)
		if domain.NormalizeDefaultExpr(idx0.WherePredicate) != `"isDeleted" = false` {
			t.Fatalf("kỳ vọng giữ nguyên camelCase trong WHERE predicate, nhận %q", idx0.WherePredicate)
		}
		snapKey := normalizeDrizzleIndexKey(`"tags" jsonb_path_ops`, true, true, false, false, "last", "")
		idx1 := res.Inputs[1].Stmt.(domain.CreateIndexStmt)
		if idx1.Keys[0] != snapKey {
			t.Fatalf("kỳ vọng khóa GIN opclass khớp giữa SQL %+v và snapshot %+v", idx1.Keys[0], snapKey)
		}
	})
}
