package domain

import "testing"

func TestExprCanonicalizer_ColumnTypeAndRedundantCast(t *testing.T) {
	t.Run("gỡ tiền tố public. cho kiểu tùy chỉnh và mảng nhưng giữ nguyên schema khác", func(t *testing.T) {
		cases := []struct{ in, want string }{
			{"public.order_status", "order_status"},
			{"public.order_status[]", "order_status[]"},
			{"public.OrderStatus", "orderstatus"},
			{"OrderStatus", "orderstatus"},
			{"billing.plan", "billing.plan"},
			{"auth.user_role[]", "auth.user_role[]"},
		}
		for _, tc := range cases {
			if got := CanonicalizeColumnType(tc.in); got != tc.want {
				t.Errorf("CanonicalizeColumnType(%q) = %q, kỳ vọng %q", tc.in, got, tc.want)
			}
		}
	})

	t.Run("gỡ ép kiểu thừa khớp cột cho enum, chuỗi, uuid và giữ distinct khi khác giá trị", func(t *testing.T) {
		assertEquivDefaults(t, "public.order_status",
			"'pending'::\"public\".\"order_status\"",
			"'pending'::order_status",
			"'pending'",
		)
		assertEquivDefaults(t, "character varying(32)",
			"'guest'::character varying",
			"'guest'::varchar",
			"'guest'::text",
			"'guest'",
		)
		assertEquivDefaults(t, "uuid",
			"'00000000-0000-0000-0000-000000000000'::uuid",
			"'00000000-0000-0000-0000-000000000000'",
		)
		if CanonicalizeDefaultForType("order_status", "'pending'::order_status") ==
			CanonicalizeDefaultForType("order_status", "'paid'::order_status") {
			t.Fatalf("không được gộp hai giá trị enum khác nhau")
		}
	})
}

func TestExprCanonicalizer_NumericAndTemporalDefaults(t *testing.T) {
	t.Run("chuẩn hóa hằng số âm, ngoặc bao, dấu nháy đơn và số 0 thập phân thừa", func(t *testing.T) {
		assertEquivDefaults(t, "integer", "(-1)", "'-1'::int4", "-1")
		assertEquivDefaults(t, "numeric(10,2)", "(0)::numeric(10,2)", "'0.00'::numeric(10,2)", "0", "'-0.00'")
		assertEquivDefaults(t, "numeric(10,2)", "'12.50'::numeric", "12.5", "(12.50)")
		assertDistinctDefaults(t, "integer", "0", "1")
		assertDistinctDefaults(t, "integer", "-1", "1")
		assertDistinctDefaults(t, "numeric(10,2)", "12.5", "12.05")
	})

	t.Run("chuẩn hóa hàm thời gian tương đương và giữ tách biệt hàm sinh UUID", func(t *testing.T) {
		assertEquivDefaults(t, "timestamp with time zone",
			"now()", "CURRENT_TIMESTAMP", "CURRENT_TIMESTAMP()", "transaction_timestamp()",
		)
		assertEquivDefaults(t, "date", "CURRENT_DATE", "current_date")
		assertDistinctDefaults(t, "uuid", "gen_random_uuid()", "uuid_generate_v4()")
	})
}

func TestExprCanonicalizer_ArrayAndJSONDefaults(t *testing.T) {
	t.Run("tương đương mọi biểu diễn mảng rỗng và mảng hằng 1 chiều", func(t *testing.T) {
		assertEquivDefaults(t, "text[]",
			"'{}'", "'{}'::text[]", "'{}'::varchar[]", "ARRAY[]::text[]", "ARRAY[]", "'[]'",
		)
		assertEquivDefaults(t, "character varying[]",
			"ARRAY['read', 'write']::varchar[]",
			"ARRAY['read', 'write']::text[]",
			`'{"read","write"}'::text[]`,
			`'{read,write}'`,
		)
		assertEquivDefaults(t, "integer[]", "ARRAY[1, 2]::int4[]", "'{1,2}'::integer[]")
		assertDistinctDefaults(t, "text[]", "ARRAY['a']::text[]", "ARRAY['b']::text[]")
	})

	t.Run("chuẩn hóa JSON/JSONB theo khóa sắp xếp tất định và không gộp giá trị khác nhau", func(t *testing.T) {
		assertEquivDefaults(t, "jsonb",
			`'{"b": 2, "a": 1}'::jsonb`,
			`'{"a":1,"b":2}'::jsonb`,
			`'{"a": 1, "b": 2}'`,
		)
		assertEquivDefaults(t, "jsonb", `'[]'::jsonb`, `'[]'`, `' [ ] '::json`)
		assertDistinctDefaults(t, "jsonb", `'{"a":1}'::jsonb`, `'{"a":2}'::jsonb`)
	})
}

func assertEquivDefaults(t *testing.T, colType string, exprs ...string) {
	t.Helper()
	if len(exprs) < 2 {
		t.Fatalf("cần ít nhất 2 biểu thức để kiểm tương đương")
	}
	want := CanonicalizeDefaultForType(colType, exprs[0])
	for _, expr := range exprs[1:] {
		got := CanonicalizeDefaultForType(colType, expr)
		if got != want {
			t.Errorf("DEFAULT(%s) %q -> %q không khớp với %q -> %q", colType, expr, got, exprs[0], want)
		}
	}
}

func assertDistinctDefaults(t *testing.T, colType, a, b string) {
	t.Helper()
	ca := CanonicalizeDefaultForType(colType, a)
	cb := CanonicalizeDefaultForType(colType, b)
	if ca == cb {
		t.Errorf("DEFAULT(%s) %q và %q bị gộp nhầm thành %q", colType, a, b, ca)
	}
}
