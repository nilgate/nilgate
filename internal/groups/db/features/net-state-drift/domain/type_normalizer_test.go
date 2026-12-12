package domain

import (
	"slices"
	"testing"
)

func TestNormalizePGType_AliasesArraysAndSerials(t *testing.T) {
	t.Run("chuẩn hóa đầy đủ bí danh kiểu PG, tham số, pg_catalog và mảng", func(t *testing.T) {
		cases := []struct {
			in   string
			want string
		}{
			{"int", "integer"}, {"int4", "integer"}, {"INTEGER", "integer"}, {"pg_catalog.int4", "integer"},
			{"int8", "bigint"}, {"BIGINT", "bigint"}, {"int2", "smallint"}, {"smallint", "smallint"},
			{"bool", "boolean"}, {"BOOLEAN", "boolean"}, {"float8", "double precision"}, {"double   precision", "double precision"},
			{"float4", "real"}, {"decimal", "numeric"}, {"decimal(10, 2)", "numeric(10,2)"}, {"numeric( 12 , 4 )", "numeric(12,4)"},
			{"varchar", "character varying"}, {"varchar(255)", "character varying(255)"}, {"character varying(64)", "character varying(64)"},
			{"char", "character(1)"}, {"character", "character(1)"}, {"char(4)", "character(4)"}, {"bpchar(8)", "character(8)"},
			{"varbit", "bit varying"}, {"varbit(16)", "bit varying(16)"}, {"bit varying(8)", "bit varying(8)"},
			{"timestamptz", "timestamp with time zone"}, {"timestamptz(6)", "timestamp(6) with time zone"},
			{"timestamp(3) with time zone", "timestamp(3) with time zone"}, {"timestamp", "timestamp without time zone"},
			{"timestamp(6)", "timestamp(6) without time zone"}, {"timestamp without time zone", "timestamp without time zone"},
			{"timetz", "time with time zone"}, {"timetz(2)", "time(2) with time zone"}, {"time", "time without time zone"},
			{"time(4) without time zone", "time(4) without time zone"},
			{"int4[]", "integer[]"}, {"integer []", "integer[]"}, {"_int4", "integer[]"}, {"pg_catalog._int8", "bigint[]"},
			{"varchar(32)[]", "character varying(32)[]"}, {"text[][]", "text[][]"}, {"integer[4]", "integer[]"},
			{"public.order_status", "public.order_status"}, {`"public"."OrderStatus"`, "public.OrderStatus"}, {`"OrderStatus"[]`, "OrderStatus[]"},
		}
		for _, tc := range cases {
			got := NormalizePGType(tc.in)
			if got.CanonicalType != tc.want || got.IsSerial || got.ImpliesNotNull {
				t.Fatalf("NormalizePGType(%q) = %+v, kỳ vọng CanonicalType=%q", tc.in, got, tc.want)
			}
		}
	})

	t.Run("nhận diện serial, bigserial, smallserial và suy ra NOT NULL", func(t *testing.T) {
		cases := []struct{ in, want string }{
			{"serial", "integer"}, {"serial4", "integer"},
			{"bigserial", "bigint"}, {"serial8", "bigint"},
			{"smallserial", "smallint"}, {"serial2", "smallint"},
		}
		for _, tc := range cases {
			got := NormalizePGType(tc.in)
			if got.CanonicalType != tc.want || !got.IsSerial || !got.ImpliesNotNull {
				t.Fatalf("NormalizePGType(%q) = %+v, kỳ vọng serial->%q", tc.in, got, tc.want)
			}
		}
	})
}

func TestNormalizeDefaultExprAndColumnSpec(t *testing.T) {
	t.Run("chuẩn hóa DEFAULT: ngoặc lồng, bảo toàn chuỗi, boolean, now() và ép kiểu ::type", func(t *testing.T) {
		cases := []struct{ in, want string }{
			{"((TRUE))", "true"},
			{"('t'::boolean)", "true"},
			{"'true'::bool", "true"},
			{"FALSE", "false"},
			{"'f'::boolean", "false"},
			{"NULL::text", "NULL"},
			{"CURRENT_TIMESTAMP", "now()"},
			{"CURRENT_TIMESTAMP()", "now()"},
			{"  NOW( ) ", "now()"},
			{"GEN_RANDOM_UUID()", "gen_random_uuid()"},
			{"'Hello   World'::varchar", "'Hello   World'::character varying"},
			{"('abc')::character varying", "'abc'::character varying"},
			{"'{}'::int4[]", "'{}'::integer[]"},
			{"'(a)' || '(b)'", "'(a)' || '(b)'"},
		}
		for _, tc := range cases {
			if got := NormalizeDefaultExpr(tc.in); got != tc.want {
				t.Fatalf("NormalizeDefaultExpr(%q) = %q, kỳ vọng %q", tc.in, got, tc.want)
			}
		}
	})

	t.Run("CanonicalizeColumnSpec khớp hoàn toàn giữa serial và integer NOT NULL DEFAULT nextval", func(t *testing.T) {
		fromSerial := CanonicalizeColumnSpec("", "users", "id", "serial", false, false, "")
		fromExpanded := CanonicalizeColumnSpec("public", "users", "id", "int4", true, true, "nextval('users_id_seq'::regclass)")
		wantDefault := BuildSerialDefault("public", "users", "id")
		if fromSerial != fromExpanded || fromSerial.CanonicalDefault != wantDefault || !fromSerial.NotNull || !fromSerial.HasDefault {
			t.Fatalf("serial và nextval mở rộng phải khớp 100%%:\nserial:   %+v\nexpanded: %+v", fromSerial, fromExpanded)
		}
	})
}

func TestSchemaModel_IdentifiersFKActionsAndDeepClone(t *testing.T) {
	t.Run("chuẩn hóa định danh PG, khóa bảng mặc định public và hành động khóa ngoại", func(t *testing.T) {
		if got := NormalizePGIdentifier(`"MixedCase""Col"`); got != `MixedCase"Col` {
			t.Fatalf("định danh trong ngoặc kép sai: %q", got)
		}
		if got := NormalizePGIdentifier("  Orders_Table "); got != "orders_table" {
			t.Fatalf("định danh không ngoặc kép sai: %q", got)
		}
		if got := CanonicalTableKey("", "Users"); got != "public.users" {
			t.Fatalf("CanonicalTableKey mặc định schema public sai: %q", got)
		}
		if got := NormalizeFKAction(""); got != "NO ACTION" {
			t.Fatalf("FK action rỗng phải về NO ACTION, nhận %q", got)
		}
		if got := NormalizeFKAction("  set   null "); got != "SET NULL" {
			t.Fatalf("FK action set null sai: %q", got)
		}
	})

	t.Run("SchemaModel.Clone tạo bản sao sâu độc lập ở mọi map, slice và pointer con", func(t *testing.T) {
		orig := NewSchemaModel()
		tbl := NewTableModel("", "users")
		tbl.Columns["id"] = &ColumnModel{Name: "id", CanonicalType: "bigint", NotNull: true}
		tbl.ColumnOrder = []string{"id"}
		tbl.PrimaryKey = &PrimaryKeyModel{Name: "users_pkey", Columns: []string{"id"}}
		tbl.UniqueConstraints["uq_email"] = &UniqueConstraintModel{Name: "uq_email", Columns: []string{"email"}}
		tbl.ForeignKeys["fk_org"] = &ForeignKeyModel{
			Name: "fk_org", Columns: []string{"org_id"}, RefSchema: "public", RefTable: "orgs",
			RefColumns: []string{"id"}, OnDelete: "CASCADE", OnUpdate: "NO ACTION",
		}
		tbl.Indexes["idx_org"] = &IndexModel{Name: "idx_org", Method: "btree", Keys: []IndexKey{{Column: "org_id"}}}
		orig.Tables[CanonicalTableKey("", "users")] = tbl
		orig.Tables[CanonicalTableKey("app", "orders")] = NewTableModel("app", "orders")
		orig.Enums["public.role"] = EnumModel{Schema: "public", Name: "role", Values: []string{"admin", "user"}}

		cloned := orig.Clone()
		if !slices.Equal(cloned.SortedTableKeys(), []string{"app.orders", "public.users"}) {
			t.Fatalf("SortedTableKeys sai: %v", cloned.SortedTableKeys())
		}
		cTbl := cloned.Tables["public.users"]
		cTbl.Columns["id"].CanonicalType = "text"
		cTbl.ColumnOrder[0] = "mutated"
		cTbl.PrimaryKey.Columns[0] = "mutated"
		cTbl.UniqueConstraints["uq_email"].Columns[0] = "mutated"
		cTbl.ForeignKeys["fk_org"].RefColumns[0] = "mutated"
		cTbl.Indexes["idx_org"].Keys[0].Column = "mutated"
		cloned.Enums["public.role"].Values[0] = "mutated"

		if orig.Tables["public.users"].Columns["id"].CanonicalType != "bigint" ||
			orig.Tables["public.users"].ColumnOrder[0] != "id" ||
			orig.Tables["public.users"].PrimaryKey.Columns[0] != "id" ||
			orig.Tables["public.users"].UniqueConstraints["uq_email"].Columns[0] != "email" ||
			orig.Tables["public.users"].ForeignKeys["fk_org"].RefColumns[0] != "id" ||
			orig.Tables["public.users"].Indexes["idx_org"].Keys[0].Column != "org_id" ||
			orig.Enums["public.role"].Values[0] != "admin" {
			t.Fatalf("sửa bản Clone đã làm biến đổi bản gốc SchemaModel: %+v", orig.Tables["public.users"])
		}
	})
}
