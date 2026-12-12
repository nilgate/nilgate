package domain

import (
	"errors"
	"slices"
	"testing"
)

func assertApplyErr(t *testing.T, err error, wantKind ApplyErrorKind) {
	t.Helper()
	var ae *ApplyError
	if !errors.As(err, &ae) || ae.Kind != wantKind {
		t.Fatalf("kỳ vọng ApplyError[%s], nhận %v", wantKind, err)
	}
}

func TestApply_TC019CreateAndAlterTableImmutability(t *testing.T) {
	t.Run("TC-019: CREATE TABLE serial + NOT NULL rồi ALTER đa action bảo toàn bất biến initial", func(t *testing.T) {
		initial := NewSchemaModel()
		stmts := []DDLStatement{
			CreateTableStmt{
				Line: 1, Name: "users",
				Columns: []ColumnSpec{
					{Name: "id", RawType: "serial", PrimaryKey: true},
					{Name: "email", RawType: "varchar(20)", NotNull: true, HasDefault: true, RawDefault: "'guest'::varchar", Unique: true},
					{Name: "created_at", RawType: "timestamptz", NotNull: true, HasDefault: true, RawDefault: "CURRENT_TIMESTAMP"},
				},
			},
			AlterTableStmt{
				Line: 8, Name: "users",
				Actions: []AlterTableAction{
					{Kind: AlterDropNotNull, ColumnName: "email"},
					{Kind: AlterColumnType, ColumnName: "email", NewType: "text"},
					{Kind: AlterDropDefault, ColumnName: "email"},
					{Kind: AlterAddColumn, Column: ColumnSpec{Name: "status", RawType: "int4", NotNull: true, HasDefault: true, RawDefault: "0"}},
				},
			},
		}
		got, err := ApplyStatements(initial, stmts)
		if err != nil {
			t.Fatalf("ApplyStatements thất bại: %v", err)
		}
		if len(initial.Tables) != 0 {
			t.Fatalf("initial state bị mutate trái quy tắc bất biến: %+v", initial.Tables)
		}
		tbl := got.Tables["public.users"]
		if tbl == nil || tbl.PrimaryKey == nil || !slices.Equal(tbl.PrimaryKey.Columns, []string{"id"}) {
			t.Fatalf("thiếu bảng users hoặc PK cột id: %+v", tbl)
		}
		email := tbl.Columns["email"]
		if email.CanonicalType != "text" || email.NotNull || email.HasDefault || email.CanonicalDefault != "" {
			t.Fatalf("cột email sau ALTER sai: %+v", email)
		}
		if tbl.Columns["created_at"].CanonicalDefault != "now()" || tbl.Columns["status"].CanonicalType != "integer" {
			t.Fatalf("chuẩn hóa created_at/status sai: %+v %+v", tbl.Columns["created_at"], tbl.Columns["status"])
		}
		if !slices.Equal(tbl.ColumnOrder, []string{"id", "email", "created_at", "status"}) {
			t.Fatalf("ColumnOrder sai: %v", tbl.ColumnOrder)
		}
	})
}

func TestApply_DropRenameSetSchemaAndFKCascade(t *testing.T) {
	t.Run("DROP TABLE chặn khi còn FK trỏ tới nếu thiếu CASCADE và dọn FK khi có CASCADE", func(t *testing.T) {
		state := NewSchemaModel()
		orgs := NewTableModel("public", "orgs")
		orgs.Columns["id"] = &ColumnModel{Name: "id", CanonicalType: "bigint", NotNull: true}
		orgs.ColumnOrder = []string{"id"}
		users := NewTableModel("public", "users")
		users.Columns["org_id"] = &ColumnModel{Name: "org_id", CanonicalType: "bigint"}
		users.ColumnOrder = []string{"org_id"}
		users.ForeignKeys["fk_users_org"] = &ForeignKeyModel{
			Name: "fk_users_org", Columns: []string{"org_id"}, RefSchema: "public", RefTable: "orgs", RefColumns: []string{"id"},
		}
		state.Tables["public.orgs"] = orgs
		state.Tables["public.users"] = users

		_, errNoCascade := Apply(DropTableStmt{Line: 5, Targets: []TableTarget{{Name: "orgs"}}}, state)
		assertApplyErr(t, errNoCascade, ErrDependentObjectsExist)

		afterDrop, err := Apply(DropTableStmt{Line: 6, Targets: []TableTarget{{Name: "orgs"}}, Cascade: true}, state)
		if err != nil {
			t.Fatalf("DROP TABLE CASCADE phải thành công: %v", err)
		}
		if _, exists := afterDrop.Tables["public.orgs"]; exists || len(afterDrop.Tables["public.users"].ForeignKeys) != 0 {
			t.Fatalf("DROP CASCADE phải xóa orgs và dọn FK phụ thuộc: %+v", afterDrop.Tables)
		}
	})

	t.Run("RENAME TABLE và SET SCHEMA cập nhật khóa bảng và RefSchema/RefTable của FK bảng con", func(t *testing.T) {
		state := NewSchemaModel()
		orgs := NewTableModel("public", "orgs")
		orgs.Columns["id"] = &ColumnModel{Name: "id", CanonicalType: "bigint"}
		users := NewTableModel("public", "users")
		users.ForeignKeys["fk_org"] = &ForeignKeyModel{
			Name: "fk_org", Columns: []string{"org_id"}, RefSchema: "public", RefTable: "orgs", RefColumns: []string{"id"},
		}
		state.Tables["public.orgs"] = orgs
		state.Tables["public.users"] = users

		next, err := ApplyStatements(state, []DDLStatement{
			RenameTableStmt{Line: 2, OldName: "orgs", NewName: "tenants"},
			SetTableSchemaStmt{Line: 3, OldSchema: "public", Name: "tenants", NewSchema: "core"},
		})
		if err != nil {
			t.Fatalf("RENAME/SET SCHEMA thất bại: %v", err)
		}
		if next.Tables["core.tenants"] == nil || next.Tables["public.orgs"] != nil {
			t.Fatalf("khóa bảng sau RENAME + SET SCHEMA sai: %v", next.SortedTableKeys())
		}
		fk := next.Tables["public.users"].ForeignKeys["fk_org"]
		if fk.RefSchema != "core" || fk.RefTable != "tenants" {
			t.Fatalf("FK bảng con chưa được cập nhật theo RENAME/SET SCHEMA: %+v", fk)
		}
	})
}

func TestApply_RenameAndDropColumns(t *testing.T) {
	t.Run("RENAME COLUMN đồng bộ ColumnOrder, PK, Index, FK cục bộ và RefColumns FK bảng con", func(t *testing.T) {
		state := NewSchemaModel()
		parent := NewTableModel("public", "accounts")
		parent.Columns["acc_id"] = &ColumnModel{Name: "acc_id", CanonicalType: "uuid", NotNull: true}
		parent.Columns["code"] = &ColumnModel{Name: "code", CanonicalType: "text"}
		parent.ColumnOrder = []string{"acc_id", "code"}
		parent.PrimaryKey = &PrimaryKeyModel{Name: "accounts_pkey", Columns: []string{"acc_id"}}
		parent.Indexes["idx_acc_code"] = &IndexModel{Name: "idx_acc_code", Keys: []IndexKey{{Column: "code"}}}
		child := NewTableModel("public", "ledgers")
		child.ForeignKeys["fk_acc"] = &ForeignKeyModel{
			Name: "fk_acc", Columns: []string{"account_id"}, RefSchema: "public", RefTable: "accounts", RefColumns: []string{"acc_id"},
		}
		state.Tables["public.accounts"] = parent
		state.Tables["public.ledgers"] = child

		next, err := Apply(AlterTableStmt{
			Line: 10, Name: "accounts",
			Actions: []AlterTableAction{
				{Kind: AlterRenameColumn, ColumnName: "acc_id", NewName: "id"},
				{Kind: AlterDropColumn, ColumnName: "code"},
			},
		}, state)
		if err != nil {
			t.Fatalf("RENAME/DROP COLUMN thất bại: %v", err)
		}
		p := next.Tables["public.accounts"]
		if !slices.Equal(p.ColumnOrder, []string{"id"}) || !slices.Equal(p.PrimaryKey.Columns, []string{"id"}) {
			t.Fatalf("ColumnOrder hoặc PK sau RENAME/DROP sai: order=%v pk=%+v", p.ColumnOrder, p.PrimaryKey)
		}
		if len(p.Indexes) != 0 {
			t.Fatalf("DROP COLUMN code phải dọn index idx_acc_code: %+v", p.Indexes)
		}
		if !slices.Equal(next.Tables["public.ledgers"].ForeignKeys["fk_acc"].RefColumns, []string{"id"}) {
			t.Fatalf("RefColumns FK bảng con chưa đổi sang id: %+v", next.Tables["public.ledgers"].ForeignKeys["fk_acc"])
		}
	})
}

func TestApply_EnumsAndStructuredErrors(t *testing.T) {
	t.Run("CREATE/ALTER/DROP ENUM và bắt các mã lỗi có cấu trúc khi thiếu bảng/cột/trùng tên", func(t *testing.T) {
		got, err := ApplyStatements(NewSchemaModel(), []DDLStatement{
			CreateEnumStmt{Line: 1, Name: "order_status", Values: []string{"draft", "paid"}},
			AlterEnumAddValueStmt{Line: 2, Name: "order_status", NewValue: "pending", AfterValue: "draft"},
			AlterEnumAddValueStmt{Line: 3, Name: "order_status", NewValue: "pending", IfNotExists: true},
			CreateTableStmt{Line: 4, Name: "orders", Columns: []ColumnSpec{{Name: "id", RawType: "bigint"}}},
			CreateTableStmt{Line: 5, Name: "orders", IfNotExists: true},
		})
		if err != nil {
			t.Fatalf("chuỗi ENUM + IF NOT EXISTS thất bại: %v", err)
		}
		if !slices.Equal(got.Enums["public.order_status"].Values, []string{"draft", "pending", "paid"}) {
			t.Fatalf("giá trị ENUM sau ADD VALUE AFTER sai: %v", got.Enums["public.order_status"].Values)
		}

		_, errNil := Apply(nil, got)
		assertApplyErr(t, errNil, ErrNilStatement)
		_, errDupTbl := Apply(CreateTableStmt{Line: 6, Name: "orders"}, got)
		assertApplyErr(t, errDupTbl, ErrTableAlreadyExists)
		_, errNoTbl := Apply(DropTableStmt{Line: 7, Targets: []TableTarget{{Name: "missing"}}}, got)
		assertApplyErr(t, errNoTbl, ErrTableNotFound)
		_, errNoCol := Apply(AlterTableStmt{Line: 8, Name: "orders", Actions: []AlterTableAction{{Kind: AlterSetNotNull, ColumnName: "ghost"}}}, got)
		assertApplyErr(t, errNoCol, ErrColumnNotFound)

		dropped, err := Apply(DropEnumStmt{Line: 9, Names: []string{"order_status"}}, got)
		if err != nil || len(dropped.Enums) != 0 {
			t.Fatalf("DROP ENUM phải xóa sạch enum: err=%v enums=%+v", err, dropped.Enums)
		}
	})
}

func TestApply_EdgeCasesConstraintsIfExistsAndDropColFK(t *testing.T) {
	t.Run("ràng buộc mức bảng, IF EXISTS/IF NOT EXISTS, SET DEFAULT nextval và DROP COLUMN CASCADE", func(t *testing.T) {
		got, err := ApplyStatements(NewSchemaModel(), []DDLStatement{
			CreateEnumStmt{Line: 1, Name: "tier", Values: []string{"pro"}},
			AlterEnumAddValueStmt{Line: 2, Name: "tier", NewValue: "free", BeforeValue: "pro"},
			AlterEnumAddValueStmt{Line: 3, Name: "tier", NewValue: "enterprise"},
			CreateTableStmt{
				Line: 4, Name: "orgs",
				Columns:     []ColumnSpec{{Name: "id", RawType: "bigint"}, {Name: "slug", RawType: "text"}},
				Constraints: []TableConstraintSpec{{Kind: ConstraintPrimaryKey, Columns: []string{"id"}}, {Kind: ConstraintUnique, Columns: []string{"slug"}}},
			},
			CreateTableStmt{
				Line: 5, Name: "members",
				Columns: []ColumnSpec{{Name: "id", RawType: "int4"}, {Name: "org_id", RawType: "bigint"}},
				Constraints: []TableConstraintSpec{{
					Kind: ConstraintForeignKey, Columns: []string{"org_id"}, RefTable: "orgs", RefColumns: []string{"id"}, OnDelete: "cascade",
				}},
			},
			AlterTableStmt{Line: 6, Name: "members", Actions: []AlterTableAction{
				{Kind: AlterAddColumn, Column: ColumnSpec{Name: "id", RawType: "int4"}, IfNotExists: true},
				{Kind: AlterSetNotNull, ColumnName: "id"},
				{Kind: AlterSetDefault, ColumnName: "id", RawDefault: "nextval('members_id_seq'::regclass)"},
				{Kind: AlterDropColumn, ColumnName: "missing_col", IfExists: true},
			}},
			AlterTableStmt{Line: 7, Name: "ghost_tbl", IfExists: true},
			DropTableStmt{Line: 8, Targets: []TableTarget{{Name: "ghost_tbl"}}, IfExists: true},
			RenameTableStmt{Line: 9, OldName: "ghost_tbl", NewName: "x", IfExists: true},
			SetTableSchemaStmt{Line: 10, Name: "ghost_tbl", NewSchema: "s", IfExists: true},
			DropEnumStmt{Line: 11, Names: []string{"ghost_enum"}, IfExists: true},
		})
		if err != nil {
			t.Fatalf("chuỗi biên hợp lệ thất bại: %v", err)
		}
		if !slices.Equal(got.Enums["public.tier"].Values, []string{"free", "pro", "enterprise"}) {
			t.Fatalf("ENUM tier sau Before/Append sai: %v", got.Enums["public.tier"].Values)
		}
		if got.Tables["public.members"].Columns["id"].CanonicalDefault != "nextval('public.members_id_seq'::regclass)" {
			t.Fatalf("SET DEFAULT nextval chưa chuẩn hóa schema: %+v", got.Tables["public.members"].Columns["id"])
		}
		_, errDep := Apply(AlterTableStmt{Line: 12, Name: "orgs", Actions: []AlterTableAction{{Kind: AlterDropColumn, ColumnName: "id"}}}, got)
		assertApplyErr(t, errDep, ErrDependentObjectsExist)
		afterDropCol, err := Apply(AlterTableStmt{Line: 13, Name: "orgs", Actions: []AlterTableAction{{Kind: AlterDropColumn, ColumnName: "id", Cascade: true}}}, got)
		if err != nil || len(afterDropCol.Tables["public.members"].ForeignKeys) != 0 {
			t.Fatalf("DROP COLUMN CASCADE phải dọn FK bảng con: err=%v fks=%+v", err, afterDropCol.Tables["public.members"].ForeignKeys)
		}
	})
}
