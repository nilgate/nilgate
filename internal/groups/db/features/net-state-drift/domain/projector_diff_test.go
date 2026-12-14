package domain

import (
	"slices"
	"strings"
	"testing"
)

func hasDrift(items []DriftItem, kind DriftKind, obj, attr string) (DriftItem, bool) {
	for _, it := range items {
		if it.Kind == kind && (obj == "" || it.ObjectName == obj) && (attr == "" || it.Attribute == attr) {
			return it, true
		}
	}
	return DriftItem{}, false
}

func TestProjectAndDiff_TC019AndPartitionedIndexDDL(t *testing.T) {
	t.Run("TC-019: phát hiện lệch NOT NULL, kiểu cột và thiếu index kèm SuggestedDDL an toàn", func(t *testing.T) {
		target, err := ApplyStatements(NewSchemaModel(), []DDLStatement{
			CreateTableStmt{Line: 1, Name: "users", Columns: []ColumnSpec{
				{Name: "id", RawType: "bigint", PrimaryKey: true},
				{Name: "phone", RawType: "varchar(20)", NotNull: true},
			}},
			CreateIndexStmt{Line: 2, Name: "idx_users_phone", Table: "users", Keys: []IndexKey{{Column: "phone"}}},
			CreateTableStmt{Line: 3, Name: "events", IsPartitioned: true, Columns: []ColumnSpec{{Name: "ts", RawType: "timestamptz"}}},
			CreateIndexStmt{Line: 4, Name: "idx_events_ts", Table: "events", Keys: []IndexKey{{Column: "ts"}}},
		})
		if err != nil {
			t.Fatalf("dựng target thất bại: %v", err)
		}
		final, err := ApplyStatements(NewSchemaModel(), []DDLStatement{
			CreateTableStmt{Line: 1, Name: "users", Columns: []ColumnSpec{
				{Name: "id", RawType: "bigint", PrimaryKey: true},
				{Name: "phone", RawType: "text", NotNull: false},
			}},
			CreateTableStmt{Line: 2, Name: "events", IsPartitioned: true, Columns: []ColumnSpec{{Name: "ts", RawType: "timestamptz"}}},
		})
		if err != nil {
			t.Fatalf("dựng final thất bại: %v", err)
		}

		res := ProjectAndDiff(final, target)
		if res.Match {
			t.Fatalf("TC-019 bắt buộc phát hiện lệch: %+v", res)
		}
		notNullDrift, okNN := hasDrift(res.Items, DriftColumnMismatch, "phone", "not_null")
		if !okNN || notNullDrift.SuggestedDDL != `ALTER TABLE "public"."users" ALTER COLUMN "phone" SET NOT NULL;` {
			t.Fatalf("lệch NOT NULL trên phone sai: %+v", notNullDrift)
		}
		typeDrift, okType := hasDrift(res.Items, DriftColumnMismatch, "phone", "type")
		if !okType || typeDrift.SuggestedDDL != `ALTER TABLE "public"."users" ALTER COLUMN "phone" TYPE character varying(20);` {
			t.Fatalf("lệch kiểu trên phone sai: %+v", typeDrift)
		}
		idxNormal, okIdx := hasDrift(res.Items, DriftIndexMissing, "idx_users_phone", "")
		if !okIdx || !strings.Contains(idxNormal.SuggestedDDL, "CREATE INDEX CONCURRENTLY") {
			t.Fatalf("thiếu index bảng thường phải gợi ý CONCURRENTLY: %+v", idxNormal)
		}
		idxPart, okPart := hasDrift(res.Items, DriftIndexMissing, "idx_events_ts", "")
		if !okPart || !strings.Contains(idxPart.SuggestedDDL, "ON ONLY") || strings.Contains(idxPart.SuggestedDDL, "CONCURRENTLY") {
			t.Fatalf("thiếu index bảng phân vùng phải gợi ý ON ONLY (cấm CONCURRENTLY): %+v", idxPart)
		}
	})
}

func TestProjectAndDiff_AntiFalsePositiveAutoNames(t *testing.T) {
	t.Run("chống báo giả khi khác tên tự sinh PK, UNIQUE, FK, INDEX giữa PG DDL và Drizzle Snapshot", func(t *testing.T) {
		final, err := ApplyStatements(NewSchemaModel(), []DDLStatement{
			CreateTableStmt{Line: 1, Name: "orgs", Columns: []ColumnSpec{{Name: "id", RawType: "bigint", PrimaryKey: true}}},
			CreateTableStmt{Line: 2, Name: "users", Columns: []ColumnSpec{
				{Name: "id", RawType: "serial", PrimaryKey: true},
				{Name: "email", RawType: "varchar(100)", Unique: true},
				{Name: "org_id", RawType: "bigint"},
			}, Constraints: []TableConstraintSpec{
				{Kind: ConstraintForeignKey, Columns: []string{"org_id"}, RefTable: "orgs", RefColumns: []string{"id"}, OnDelete: "cascade"},
			}},
			CreateIndexStmt{Line: 3, Table: "users", Keys: []IndexKey{{Column: "org_id"}}},
		})
		if err != nil {
			t.Fatalf("dựng final thất bại: %v", err)
		}
		target := final.Clone()
		u := target.Tables["public.users"]
		u.PrimaryKey.Name = "users_id_pk"
		uq := u.UniqueConstraints["users_email_key"]
		delete(u.UniqueConstraints, "users_email_key")
		uq.Name = "users_email_unique"
		u.UniqueConstraints[uq.Name] = uq
		fk := u.ForeignKeys["users_org_id_fkey"]
		delete(u.ForeignKeys, "users_org_id_fkey")
		fk.Name = "users_org_id_orgs_id_fk"
		u.ForeignKeys[fk.Name] = fk
		idx := u.Indexes["users_org_id_idx"]
		delete(u.Indexes, "users_org_id_idx")
		idx.Name = "idx_users_org_drizzle"
		u.Indexes[idx.Name] = idx

		res := ProjectAndDiff(final, target)
		if !res.Match || len(res.Items) != 0 {
			t.Fatalf("khác tên tự sinh nhưng cùng ngữ nghĩa không được báo lệch giả: %+v", res.Items)
		}
	})
}

func TestProjectAndDiff_AllStructuralDrifts(t *testing.T) {
	t.Run("bắt đủ lệch Table, Column, PK, Unique, FK, Index và Enum", func(t *testing.T) {
		target := NewSchemaModel()
		target.Enums["public.role"] = EnumModel{Schema: "public", Name: "role", Values: []string{"admin", "user"}}
		target.Enums["public.missing_enum"] = EnumModel{Schema: "public", Name: "missing_enum", Values: []string{"a"}}
		tTbl := NewTableModel("public", "orders")
		tTbl.Columns["id"] = &ColumnModel{Name: "id", CanonicalType: "bigint", NotNull: true}
		tTbl.Columns["code"] = &ColumnModel{Name: "code", CanonicalType: "text", HasDefault: true, CanonicalDefault: "'open'"}
		tTbl.PrimaryKey = &PrimaryKeyModel{Name: "orders_pkey", Columns: []string{"id"}}
		tTbl.UniqueConstraints["uq_code"] = &UniqueConstraintModel{Name: "uq_code", Columns: []string{"code"}}
		tTbl.ForeignKeys["fk_org"] = &ForeignKeyModel{
			Name: "fk_org", Columns: []string{"id"}, RefSchema: "public", RefTable: "orgs", RefColumns: []string{"id"},
			OnDelete: "CASCADE", OnUpdate: "NO ACTION",
		}
		tTbl.Indexes["idx_code"] = &IndexModel{Name: "idx_code", Method: "hash", Keys: []IndexKey{{Column: "code"}}}
		target.Tables["public.orders"] = tTbl
		target.Tables["public.missing_tbl"] = NewTableModel("public", "missing_tbl")

		final := NewSchemaModel()
		final.Enums["public.role"] = EnumModel{Schema: "public", Name: "role", Values: []string{"admin"}}
		final.Enums["public.extra_enum"] = EnumModel{Schema: "public", Name: "extra_enum", Values: []string{"x"}}
		fTbl := NewTableModel("public", "orders")
		fTbl.Columns["id"] = &ColumnModel{Name: "id", CanonicalType: "bigint", NotNull: true}
		fTbl.Columns["extra_col"] = &ColumnModel{Name: "extra_col", CanonicalType: "integer"}
		fTbl.PrimaryKey = &PrimaryKeyModel{Name: "orders_pkey", Columns: []string{"extra_col"}}
		fTbl.UniqueConstraints["uq_extra"] = &UniqueConstraintModel{Name: "uq_extra", Columns: []string{"extra_col"}}
		fTbl.ForeignKeys["fk_org"] = &ForeignKeyModel{
			Name: "fk_org", Columns: []string{"id"}, RefSchema: "public", RefTable: "orgs", RefColumns: []string{"id"},
			OnDelete: "RESTRICT", OnUpdate: "NO ACTION",
		}
		fTbl.Indexes["idx_code"] = &IndexModel{Name: "idx_code", Method: "btree", Keys: []IndexKey{{Column: "code"}}}
		fTbl.Indexes["idx_extra"] = &IndexModel{Name: "idx_extra", Method: "btree", Keys: []IndexKey{{Column: "extra_col"}}}
		final.Tables["public.orders"] = fTbl
		final.Tables["public.extra_tbl"] = NewTableModel("public", "extra_tbl")

		res := ProjectAndDiff(final, target)
		wantKinds := []DriftKind{
			DriftEnumMissing, DriftEnumExtra, DriftEnumMismatch,
			DriftTableMissing, DriftTableExtra, DriftColumnMissing, DriftColumnExtra,
			DriftPrimaryKeyMismatch, DriftUniqueMissing, DriftUniqueExtra,
			DriftForeignKeyMismatch, DriftIndexMismatch, DriftIndexExtra,
		}
		for _, k := range wantKinds {
			if _, ok := hasDrift(res.Items, k, "", ""); !ok {
				t.Fatalf("thiếu loại lệch %s trong %+v", k, res.Items)
			}
		}
	})
}

func TestProjectAndDiff_ZeroLiteralLeakBR012AndDeterminismNFR8(t *testing.T) {
	t.Run("BR-012 & NFR-8: 0 byte bẫy PII rò rỉ từ Default/Where/Expression/Enum và tất định 10 lần chạy", func(t *testing.T) {
		secret := "SECRET_PII_079099123456"
		target := NewSchemaModel()
		target.Enums["public.secret_enum"] = EnumModel{Schema: "public", Name: "secret_enum", Values: []string{secret, "other"}}
		tTbl := NewTableModel("public", "secrets")
		tTbl.Columns["note"] = &ColumnModel{Name: "note", CanonicalType: "text", HasDefault: true, CanonicalDefault: "'" + secret + "'"}
		tTbl.Indexes["idx_partial"] = &IndexModel{
			Name: "idx_partial", Method: "btree",
			Keys:           []IndexKey{{Expression: "lower(note || '" + secret + "')"}},
			WherePredicate: "note <> '" + secret + "'",
		}
		target.Tables["public.secrets"] = tTbl

		final := NewSchemaModel()
		final.Enums["public.secret_enum"] = EnumModel{Schema: "public", Name: "secret_enum", Values: []string{"other"}}
		fTbl := NewTableModel("public", "secrets")
		fTbl.Columns["note"] = &ColumnModel{Name: "note", CanonicalType: "text", HasDefault: true, CanonicalDefault: "'safe'"}
		fTbl.Indexes["idx_partial"] = &IndexModel{
			Name: "idx_partial", Method: "btree",
			Keys:           []IndexKey{{Expression: "lower(note)"}},
			WherePredicate: "note IS NOT NULL",
		}
		final.Tables["public.secrets"] = fTbl

		baseline := ProjectAndDiff(final, target)
		if baseline.Match || len(baseline.Items) < 4 {
			t.Fatalf("phải bắt đủ lệch enum + default + index keys + where_predicate: %+v", baseline)
		}
		for _, it := range baseline.Items {
			joined := strings.Join([]string{it.Schema, it.Table, it.ObjectName, it.Attribute, it.ExpectedMeta, it.ActualMeta, it.SuggestedDDL}, "|")
			if strings.Contains(joined, secret) {
				t.Fatalf("rò rỉ chuỗi bẫy PII theo BR-012 trong DriftItem: %+v", it)
			}
		}
		for run := range 10 {
			got := ProjectAndDiff(final, target)
			if !slices.Equal(baseline.Items, got.Items) {
				t.Fatalf("lần chạy %d ra thứ tự DriftItems không tất định", run)
			}
		}
	})
}
