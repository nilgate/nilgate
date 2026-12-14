package domain

import "testing"

func TestEdgeCases_OSSPartialAndExpressionIndexNormalization(t *testing.T) {
	t.Run("go bo ngoac kep tren dinh danh thuong trong WHERE va bieu thuc chi muc OSS", func(t *testing.T) {
		cases := []struct {
			name     string
			snapshot string
			sqlAST   string
		}{
			{
				name:     "oss-p2-07: partial unique index voi ten bang.cot boc ngoac kep",
				snapshot: `"templates"."mailer_template_id" IS NOT NULL`,
				sqlAST:   `templates.mailer_template_id IS NOT NULL`,
			},
			{
				name:     "oss-p1-25: partial index so sanh chuoi literal",
				snapshot: `"status" <> 'failed'`,
				sqlAST:   `status <> 'failed'`,
			},
			{
				name:     "oss-p1-25: expression index lower(cot)",
				snapshot: `lower("served_url")`,
				sqlAST:   `lower(served_url)`,
			},
		}
		for _, tc := range cases {
			gotSnap := NormalizeDefaultExpr(tc.snapshot)
			gotSQL := NormalizeDefaultExpr(tc.sqlAST)
			if gotSnap != gotSQL {
				t.Errorf("%s: kỳ vọng chuẩn hóa khớp nhau, snapshot=%q vs sql=%q", tc.name, gotSnap, gotSQL)
			}
		}
	})

	t.Run("bao toan dinh danh phan biet hoa thuong va ngoac kep ben trong chuoi literal", func(t *testing.T) {
		if got := NormalizeDefaultExpr(`"CamelCol" IS NOT NULL`); got != `"CamelCol" IS NOT NULL` {
			t.Fatalf("không được gỡ ngoặc kép của định danh hoa thường: nhận %q", got)
		}
		if got := NormalizeDefaultExpr(`"status" = '"quoted"'`); got != `status = '"quoted"'` {
			t.Fatalf("không được sửa ngoặc kép bên trong chuỗi đơn: nhận %q", got)
		}
		if foldUnquotedSQLCase(`"isDeleted" = FALSE`) != foldUnquotedSQLCase(`"isDeleted" = false`) {
			t.Fatalf("foldUnquotedSQLCase phải xem FALSE và false tương đương ngoài ngoặc")
		}
		if foldUnquotedSQLCase(`"CamelCol" = 'Active'`) == foldUnquotedSQLCase(`"camelcol" = 'Active'`) {
			t.Fatalf("foldUnquotedSQLCase không được gập hoa thường trong ngoặc kép")
		}
	})
}

func TestEdgeCases_OSSArrayTypesAndNetStateProjector(t *testing.T) {
	stmts := []DDLStatement{
		CreateTableStmt{
			Line: 1, Schema: "public", Name: "items",
			Columns: []ColumnSpec{
				{Name: "id", RawType: "uuid", PrimaryKey: true, NotNull: true},
				{Name: "labels", RawType: "text[]", NotNull: true, HasDefault: true, RawDefault: `'{}'::text[]`},
				{Name: "matrix", RawType: "integer[][]", NotNull: false},
			},
		},
		CreateIndexStmt{
			Line: 8, Schema: "public", Table: "items", Name: "items_lower_label_idx",
			Unique:         true,
			Keys:           []IndexKey{{Expression: `lower("id")`}},
			WherePredicate: `"items"."matrix" IS NOT NULL`,
		},
	}

	got, err := ApplyStatements(NewSchemaModel(), stmts)
	if err != nil {
		t.Fatalf("ApplyStatements thất bại trên mẫu OSS array + expression index: %v", err)
	}
	snap := NewSchemaModel()
	snap.Tables["public.items"] = &TableModel{
		Schema:      "public",
		Name:        "items",
		ColumnOrder: []string{"id", "labels", "matrix"},
		Columns: map[string]*ColumnModel{
			"id":     {Name: "id", CanonicalType: "uuid", NotNull: true},
			"labels": {Name: "labels", CanonicalType: "text[]", NotNull: true, HasDefault: true, CanonicalDefault: `'{}'`},
			"matrix": {Name: "matrix", CanonicalType: "integer[][]"},
		},
		PrimaryKey: &PrimaryKeyModel{Name: "items_pkey", Columns: []string{"id"}},
		Indexes: map[string]*IndexModel{
			"items_lower_label_idx": {
				Name:           "items_lower_label_idx",
				Unique:         true,
				Method:         "btree",
				Keys:           []IndexKey{{Expression: "lower(id)"}},
				WherePredicate: "items.matrix is not null",
			},
		},
		UniqueConstraints: map[string]*UniqueConstraintModel{},
		ForeignKeys:       map[string]*ForeignKeyModel{},
	}

	res := ProjectAndDiff(got, snap)
	if !res.Match || len(res.Items) != 0 {
		t.Fatalf("mẫu OSS chuẩn phải trả 0 drift, nhận %+v", res.Items)
	}
}
