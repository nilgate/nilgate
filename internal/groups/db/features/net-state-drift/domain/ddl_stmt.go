package domain

import "fmt"

// DDLStmtKind phân loại lệnh DDL thuần miền dùng chung cho Apply (T2/T3), Classifier (T4) và AST mapper (T7).
type DDLStmtKind string

const (
	StmtCreateTable       DDLStmtKind = "create_table"
	StmtDropTable         DDLStmtKind = "drop_table"
	StmtRenameTable       DDLStmtKind = "rename_table"
	StmtSetTableSchema    DDLStmtKind = "set_table_schema"
	StmtAlterTable        DDLStmtKind = "alter_table"
	StmtCreateEnum        DDLStmtKind = "create_enum"
	StmtDropEnum          DDLStmtKind = "drop_enum"
	StmtAlterEnumAddValue DDLStmtKind = "alter_enum_add_value"
	StmtCreateIndex       DDLStmtKind = "create_index"
	StmtDropIndex         DDLStmtKind = "drop_index"
	StmtRenameIndex       DDLStmtKind = "rename_index"
)

// DDLStatement là giao diện chung cho mọi lệnh DDL thuần miền tác động lên SchemaModel.
type DDLStatement interface {
	Kind() DDLStmtKind
	SourceLine() int
}

// TableTarget xác định một bảng đích theo cặp schema và tên bảng.
type TableTarget struct {
	Schema string
	Name   string
}

// ColumnSpec mô tả khai báo một cột trong CREATE TABLE hoặc ALTER TABLE ADD COLUMN.
type ColumnSpec struct {
	Name           string
	RawType        string
	NotNull        bool
	HasDefault     bool
	RawDefault     string
	PrimaryKey     bool
	Unique         bool
	IsIdentity     bool
	IdentityAlways bool
}

// TableConstraintKind phân loại ràng buộc mức bảng phục vụ CREATE TABLE và ALTER TABLE (T2/T3).
type TableConstraintKind string

const (
	ConstraintPrimaryKey TableConstraintKind = "primary_key"
	ConstraintUnique     TableConstraintKind = "unique"
	ConstraintForeignKey TableConstraintKind = "foreign_key"
)

// TableConstraintSpec mô tả ràng buộc PK/UNIQUE/FK ở mức bảng.
type TableConstraintSpec struct {
	Kind             TableConstraintKind
	Name             string
	Columns          []string
	NullsNotDistinct bool
	RefSchema        string
	RefTable         string
	RefColumns       []string
	OnDelete         string
	OnUpdate         string
}

// CreateTableStmt mô tả lệnh CREATE TABLE [IF NOT EXISTS].
type CreateTableStmt struct {
	Line          int
	Schema        string
	Name          string
	IfNotExists   bool
	IsPartitioned bool
	Columns       []ColumnSpec
	Constraints   []TableConstraintSpec
}

func (s CreateTableStmt) Kind() DDLStmtKind { return StmtCreateTable }
func (s CreateTableStmt) SourceLine() int   { return s.Line }

// DropTableStmt mô tả lệnh DROP TABLE [IF EXISTS] ... [CASCADE].
type DropTableStmt struct {
	Line     int
	Targets  []TableTarget
	IfExists bool
	Cascade  bool
}

func (s DropTableStmt) Kind() DDLStmtKind { return StmtDropTable }
func (s DropTableStmt) SourceLine() int   { return s.Line }

// RenameTableStmt mô tả lệnh ALTER TABLE [IF EXISTS] ... RENAME TO ...
type RenameTableStmt struct {
	Line     int
	Schema   string
	OldName  string
	NewName  string
	IfExists bool
}

func (s RenameTableStmt) Kind() DDLStmtKind { return StmtRenameTable }
func (s RenameTableStmt) SourceLine() int   { return s.Line }

// SetTableSchemaStmt mô tả lệnh ALTER TABLE [IF EXISTS] ... SET SCHEMA ...
type SetTableSchemaStmt struct {
	Line      int
	OldSchema string
	Name      string
	NewSchema string
	IfExists  bool
}

func (s SetTableSchemaStmt) Kind() DDLStmtKind { return StmtSetTableSchema }
func (s SetTableSchemaStmt) SourceLine() int   { return s.Line }

// AlterActionKind phân loại từng hành động con trong một câu lệnh ALTER TABLE.
type AlterActionKind string

const (
	AlterAddColumn        AlterActionKind = "add_column"
	AlterDropColumn       AlterActionKind = "drop_column"
	AlterRenameColumn     AlterActionKind = "rename_column"
	AlterColumnType       AlterActionKind = "alter_column_type"
	AlterSetNotNull       AlterActionKind = "set_not_null"
	AlterDropNotNull      AlterActionKind = "drop_not_null"
	AlterSetDefault       AlterActionKind = "set_default"
	AlterDropDefault      AlterActionKind = "drop_default"
	AlterAddConstraint    AlterActionKind = "add_constraint"
	AlterDropConstraint   AlterActionKind = "drop_constraint"
	AlterRenameConstraint AlterActionKind = "rename_constraint"
)

// AlterTableAction mô tả một sub-command bên trong ALTER TABLE.
type AlterTableAction struct {
	Kind           AlterActionKind
	Column         ColumnSpec
	ColumnName     string
	NewName        string
	NewType        string
	RawDefault     string
	IfExists       bool
	IfNotExists    bool
	Cascade        bool
	Constraint     TableConstraintSpec
	ConstraintName string
}

// AlterTableStmt mô tả lệnh ALTER TABLE chứa một hoặc nhiều hành động con theo chuẩn PostgreSQL.
type AlterTableStmt struct {
	Line     int
	Schema   string
	Name     string
	IfExists bool
	Actions  []AlterTableAction
}

func (s AlterTableStmt) Kind() DDLStmtKind { return StmtAlterTable }
func (s AlterTableStmt) SourceLine() int   { return s.Line }

// CreateEnumStmt mô tả lệnh CREATE TYPE ... AS ENUM.
type CreateEnumStmt struct {
	Line        int
	Schema      string
	Name        string
	Values      []string
	IfNotExists bool
}

func (s CreateEnumStmt) Kind() DDLStmtKind { return StmtCreateEnum }
func (s CreateEnumStmt) SourceLine() int   { return s.Line }

// DropEnumStmt mô tả lệnh DROP TYPE [IF EXISTS] ... [CASCADE].
type DropEnumStmt struct {
	Line     int
	Schema   string
	Names    []string
	IfExists bool
	Cascade  bool
}

func (s DropEnumStmt) Kind() DDLStmtKind { return StmtDropEnum }
func (s DropEnumStmt) SourceLine() int   { return s.Line }

// AlterEnumAddValueStmt mô tả lệnh ALTER TYPE ... ADD VALUE [IF NOT EXISTS].
type AlterEnumAddValueStmt struct {
	Line        int
	Schema      string
	Name        string
	NewValue    string
	BeforeValue string
	AfterValue  string
	IfNotExists bool
}

func (s AlterEnumAddValueStmt) Kind() DDLStmtKind { return StmtAlterEnumAddValue }
func (s AlterEnumAddValueStmt) SourceLine() int   { return s.Line }

// ApplyErrorKind phân loại lỗi miền có cấu trúc khi áp dụng DDL lên SchemaModel (0% raw SQL).
type ApplyErrorKind string

const (
	ErrNilStatement          ApplyErrorKind = "nil_statement"
	ErrTableAlreadyExists    ApplyErrorKind = "table_already_exists"
	ErrTableNotFound         ApplyErrorKind = "table_not_found"
	ErrColumnAlreadyExists   ApplyErrorKind = "column_already_exists"
	ErrColumnNotFound        ApplyErrorKind = "column_not_found"
	ErrEnumAlreadyExists     ApplyErrorKind = "enum_already_exists"
	ErrEnumNotFound          ApplyErrorKind = "enum_not_found"
	ErrDependentObjectsExist ApplyErrorKind = "dependent_objects_exist"
	ErrUnsupportedDDLAction  ApplyErrorKind = "unsupported_ddl_action"
)

// ApplyError biểu diễn lỗi áp dụng lệnh DDL không rò rỉ nội dung SQL nguồn (BR-012).
type ApplyError struct {
	Kind   ApplyErrorKind
	Line   int
	Object string
}

// Error trả thông điệp lỗi cấu trúc ngắn gọn chứa mã loại, dòng nguồn và tên đối tượng.
func (e *ApplyError) Error() string {
	return fmt.Sprintf("apply_error[%s] line=%d object=%q", e.Kind, e.Line, e.Object)
}
