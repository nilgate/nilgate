package domain

import (
	"slices"
	"testing"
)

func seedConstraintTestState(t *testing.T) *SchemaModel {
	t.Helper()
	got, err := ApplyStatements(NewSchemaModel(), []DDLStatement{
		CreateTableStmt{
			Line: 1, Name: "orgs",
			Columns: []ColumnSpec{
				{Name: "id", RawType: "bigint"},
				{Name: "slug", RawType: "text"},
			},
		},
		CreateTableStmt{
			Line: 2, Name: "users",
			Columns: []ColumnSpec{
				{Name: "tenant_id", RawType: "bigint"},
				{Name: "user_id", RawType: "bigint"},
				{Name: "org_id", RawType: "bigint"},
				{Name: "email", RawType: "text"},
			},
		},
	})
	if err != nil {
		t.Fatalf("khởi tạo state mẫu thất bại: %v", err)
	}
	return got
}

func TestApplyConstraints_AddPKUniqueFK(t *testing.T) {
	t.Run("ADD CONSTRAINT PK phức hợp (tự bật NOT NULL), UNIQUE NullsNotDistinct, FK và tên ngầm định PG", func(t *testing.T) {
		base := seedConstraintTestState(t)
		got, err := ApplyStatements(base, []DDLStatement{
			AlterTableStmt{Line: 10, Name: "orgs", Actions: []AlterTableAction{
				{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{Kind: ConstraintPrimaryKey, Columns: []string{"id"}}},
				{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{Kind: ConstraintUnique, Columns: []string{"slug"}, NullsNotDistinct: true}},
			}},
			AlterTableStmt{Line: 11, Name: "users", Actions: []AlterTableAction{
				{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{Kind: ConstraintPrimaryKey, Columns: []string{"tenant_id", "user_id"}}},
				{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{
					Kind: ConstraintForeignKey, Columns: []string{"org_id"}, RefTable: "orgs", RefColumns: []string{"id"}, OnDelete: "cascade",
				}},
			}},
		})
		if err != nil {
			t.Fatalf("ADD CONSTRAINT thất bại: %v", err)
		}
		u := got.Tables["public.users"]
		if u.PrimaryKey == nil || u.PrimaryKey.Name != "users_pkey" || !slices.Equal(u.PrimaryKey.Columns, []string{"tenant_id", "user_id"}) {
			t.Fatalf("PK phức hợp sai: %+v", u.PrimaryKey)
		}
		if !u.Columns["tenant_id"].NotNull || !u.Columns["user_id"].NotNull {
			t.Fatalf("cột thuộc PK phức hợp phải tự bật NotNull=true")
		}
		fk := u.ForeignKeys["users_org_id_fkey"]
		if fk == nil || fk.RefSchema != "public" || fk.OnDelete != "CASCADE" || fk.OnUpdate != "NO ACTION" {
			t.Fatalf("FK chuẩn hóa sai: %+v", fk)
		}
		if uq := got.Tables["public.orgs"].UniqueConstraints["orgs_slug_key"]; uq == nil || !uq.NullsNotDistinct {
			t.Fatalf("UNIQUE NullsNotDistinct sai: %+v", uq)
		}
	})
}

func TestApplyConstraints_DropAndRename(t *testing.T) {
	t.Run("DROP CONSTRAINT bảo vệ FK phụ thuộc (CASCADE), giữ NOT NULL sau drop PK và RENAME CONSTRAINT", func(t *testing.T) {
		base := seedConstraintTestState(t)
		got, err := ApplyStatements(base, []DDLStatement{
			AlterTableStmt{Line: 10, Name: "orgs", Actions: []AlterTableAction{
				{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{Kind: ConstraintPrimaryKey, Columns: []string{"id"}}},
				{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{Kind: ConstraintUnique, Name: "uq_old", Columns: []string{"slug"}}},
			}},
			AlterTableStmt{Line: 11, Name: "users", Actions: []AlterTableAction{
				{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{
					Kind: ConstraintForeignKey, Name: "fk_user_org", Columns: []string{"org_id"}, RefTable: "orgs", RefColumns: []string{"id"},
				}},
			}},
		})
		if err != nil {
			t.Fatalf("khởi tạo ràng buộc thất bại: %v", err)
		}
		_, errDep := Apply(AlterTableStmt{Line: 12, Name: "orgs", Actions: []AlterTableAction{
			{Kind: AlterDropConstraint, ConstraintName: "orgs_pkey"},
		}}, got)
		assertApplyErr(t, errDep, ErrDependentObjectsExist)

		after, err := ApplyStatements(got, []DDLStatement{
			AlterTableStmt{Line: 13, Name: "orgs", Actions: []AlterTableAction{
				{Kind: AlterDropConstraint, ConstraintName: "orgs_pkey", Cascade: true},
				{Kind: AlterDropConstraint, ConstraintName: "ghost_con", IfExists: true},
				{Kind: AlterRenameConstraint, ConstraintName: "uq_old", NewName: "uq_new"},
			}},
		})
		if err != nil {
			t.Fatalf("DROP CASCADE + RENAME CONSTRAINT thất bại: %v", err)
		}
		o := after.Tables["public.orgs"]
		if o.PrimaryKey != nil || !o.Columns["id"].NotNull {
			t.Fatalf("sau DROP PK: PrimaryKey phải nil và cột id vẫn giữ NotNull=true: pk=%+v col=%+v", o.PrimaryKey, o.Columns["id"])
		}
		if o.UniqueConstraints["uq_new"] == nil || o.UniqueConstraints["uq_old"] != nil || len(after.Tables["public.users"].ForeignKeys) != 0 {
			t.Fatalf("RENAME CONSTRAINT hoặc dọn FK CASCADE sai: uq=%+v fks=%+v", o.UniqueConstraints, after.Tables["public.users"].ForeignKeys)
		}
	})
}

func TestApplyConstraints_ValidationErrors(t *testing.T) {
	t.Run("chặn trùng PK/tên constraint, thiếu cột, constraint rỗng và thiếu constraint khi DROP/RENAME", func(t *testing.T) {
		base := seedConstraintTestState(t)
		withPK, err := Apply(AlterTableStmt{Line: 5, Name: "orgs", Actions: []AlterTableAction{
			{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{Kind: ConstraintPrimaryKey, Name: "pk_orgs", Columns: []string{"id"}}},
		}}, base)
		if err != nil {
			t.Fatalf("thêm PK ban đầu thất bại: %v", err)
		}
		_, errDupPK := Apply(AlterTableStmt{Line: 6, Name: "orgs", Actions: []AlterTableAction{
			{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{Kind: ConstraintPrimaryKey, Columns: []string{"slug"}}},
		}}, withPK)
		assertApplyErr(t, errDupPK, ErrConstraintAlreadyExists)

		_, errSameName := Apply(AlterTableStmt{Line: 7, Name: "orgs", Actions: []AlterTableAction{
			{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{Kind: ConstraintUnique, Name: "pk_orgs", Columns: []string{"slug"}}},
		}}, withPK)
		assertApplyErr(t, errSameName, ErrConstraintAlreadyExists)

		_, errNoCol := Apply(AlterTableStmt{Line: 8, Name: "orgs", Actions: []AlterTableAction{
			{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{Kind: ConstraintUnique, Columns: []string{"ghost"}}},
		}}, withPK)
		assertApplyErr(t, errNoCol, ErrColumnNotFound)

		_, errEmpty := Apply(AlterTableStmt{Line: 9, Name: "orgs", Actions: []AlterTableAction{
			{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{Kind: ConstraintUnique}},
		}}, withPK)
		assertApplyErr(t, errEmpty, ErrInvalidConstraint)

		_, errDropMissing := Apply(AlterTableStmt{Line: 10, Name: "orgs", Actions: []AlterTableAction{
			{Kind: AlterDropConstraint, ConstraintName: "missing"},
		}}, withPK)
		assertApplyErr(t, errDropMissing, ErrConstraintNotFound)
	})
}

func TestApplyConstraints_CreateDropRenameIndexes(t *testing.T) {
	t.Run("CREATE/DROP/RENAME INDEX chuẩn hóa method, expression, WHERE, tên ngầm định và chặn trùng tên toàn schema", func(t *testing.T) {
		base := seedConstraintTestState(t)
		got, err := ApplyStatements(base, []DDLStatement{
			CreateIndexStmt{
				Line: 20, Table: "users", Unique: true, Concurrently: true,
				Keys:           []IndexKey{{Column: "email", Desc: true, NullsFirst: true, HasNullsOrder: true, OpClass: "VARCHAR_PATTERN_OPS"}},
				WherePredicate: "((email IS NOT NULL))",
			},
			CreateIndexStmt{
				Line: 21, Name: "idx_orgs_lower_slug", Table: "orgs", Method: "GIN",
				Keys: []IndexKey{{Expression: "(lower(slug))"}},
			},
			CreateIndexStmt{
				Line: 22, Name: "idx_orgs_lower_slug", Table: "users", IfNotExists: true,
				Keys: []IndexKey{{Column: "email"}},
			},
		})
		if err != nil {
			t.Fatalf("CREATE INDEX hợp lệ thất bại: %v", err)
		}
		idx := got.Tables["public.users"].Indexes["users_email_idx"]
		if idx == nil || !idx.Unique || idx.Method != "btree" || idx.WherePredicate != "email IS NOT NULL" || idx.Keys[0].OpClass != "varchar_pattern_ops" {
			t.Fatalf("chỉ mục tự sinh tên chuẩn hóa sai: %+v", idx)
		}
		exprIdx := got.Tables["public.orgs"].Indexes["idx_orgs_lower_slug"]
		if exprIdx == nil || exprIdx.Method != "gin" || exprIdx.Keys[0].Expression != "lower(slug)" {
			t.Fatalf("chỉ mục biểu thức chuẩn hóa sai: %+v", exprIdx)
		}

		_, errDupCrossTable := Apply(CreateIndexStmt{
			Line: 23, Name: "idx_orgs_lower_slug", Table: "users", Keys: []IndexKey{{Column: "email"}},
		}, got)
		assertApplyErr(t, errDupCrossTable, ErrIndexAlreadyExists)

		renamed, err := ApplyStatements(got, []DDLStatement{
			RenameIndexStmt{Line: 24, OldName: "idx_orgs_lower_slug", NewName: "idx_orgs_slug_gin"},
			DropIndexStmt{Line: 25, Targets: []IndexTarget{{Name: "users_email_idx"}}},
			DropIndexStmt{Line: 26, Targets: []IndexTarget{{Name: "ghost_idx"}}, IfExists: true},
		})
		if err != nil {
			t.Fatalf("RENAME/DROP INDEX thất bại: %v", err)
		}
		if renamed.Tables["public.orgs"].Indexes["idx_orgs_slug_gin"] == nil || len(renamed.Tables["public.users"].Indexes) != 0 {
			t.Fatalf("trạng thái chỉ mục sau RENAME/DROP sai: orgs=%+v users=%+v", renamed.Tables["public.orgs"].Indexes, renamed.Tables["public.users"].Indexes)
		}
		_, errMissingDrop := Apply(DropIndexStmt{Line: 27, Targets: []IndexTarget{{Name: "missing_idx"}}}, renamed)
		assertApplyErr(t, errMissingDrop, ErrIndexNotFound)
	})
}

func TestApplyConstraints_RenamePKFKAndIndexErrorPaths(t *testing.T) {
	t.Run("RENAME/DROP PK, UNIQUE, FK và nhánh lỗi của CREATE/RENAME INDEX", func(t *testing.T) {
		base := seedConstraintTestState(t)
		got, err := ApplyStatements(base, []DDLStatement{
			AlterTableStmt{Line: 1, Name: "orgs", Actions: []AlterTableAction{
				{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{Kind: ConstraintPrimaryKey, Columns: []string{"id"}}},
				{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{Kind: ConstraintUnique, Name: "uq_slug", Columns: []string{"slug"}}},
				{Kind: AlterRenameConstraint, ConstraintName: "orgs_pkey", NewName: "pk_orgs_v2"},
			}},
			AlterTableStmt{Line: 2, Name: "users", Actions: []AlterTableAction{
				{Kind: AlterAddConstraint, Constraint: TableConstraintSpec{Kind: ConstraintForeignKey, Name: "fk_u_org", Columns: []string{"org_id"}, RefTable: "orgs", RefColumns: []string{"id"}}},
				{Kind: AlterRenameConstraint, ConstraintName: "fk_u_org", NewName: "fk_u_org_v2"},
				{Kind: AlterDropConstraint, ConstraintName: "fk_u_org_v2"},
			}},
			AlterTableStmt{Line: 3, Name: "orgs", Actions: []AlterTableAction{{Kind: AlterDropConstraint, ConstraintName: "uq_slug"}}},
			CreateIndexStmt{Line: 4, Table: "orgs", Keys: []IndexKey{{Expression: "lower(slug)"}}},
			RenameIndexStmt{Line: 5, OldName: "ghost_idx", NewName: "x", IfExists: true},
		})
		if err != nil {
			t.Fatalf("chuỗi rename/drop PK/FK/Unique/Index thất bại: %v", err)
		}
		if got.Tables["public.orgs"].PrimaryKey.Name != "pk_orgs_v2" || got.Tables["public.orgs"].Indexes["orgs_expr1_idx"] == nil {
			t.Fatalf("tên PK hoặc index biểu thức mặc định sai: %+v", got.Tables["public.orgs"])
		}
		_, errRenMiss := Apply(AlterTableStmt{Line: 6, Name: "orgs", Actions: []AlterTableAction{{Kind: AlterRenameConstraint, ConstraintName: "none", NewName: "x"}}}, got)
		assertApplyErr(t, errRenMiss, ErrConstraintNotFound)
		_, errIdxTbl := Apply(CreateIndexStmt{Line: 7, Table: "ghost", Keys: []IndexKey{{Column: "id"}}}, got)
		assertApplyErr(t, errIdxTbl, ErrTableNotFound)
		_, errIdxCol := Apply(CreateIndexStmt{Line: 8, Table: "orgs", Keys: []IndexKey{{Column: "ghost"}}}, got)
		assertApplyErr(t, errIdxCol, ErrColumnNotFound)
		_, errIdxKey := Apply(CreateIndexStmt{Line: 9, Table: "orgs"}, got)
		assertApplyErr(t, errIdxKey, ErrInvalidConstraint)
		_, errRenIdx := Apply(RenameIndexStmt{Line: 10, OldName: "missing", NewName: "y"}, got)
		assertApplyErr(t, errRenIdx, ErrIndexNotFound)
	})
}
