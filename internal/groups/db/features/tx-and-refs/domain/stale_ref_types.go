package domain

// DestructiveDDLOpKind phân loại thao tác DDL tạo/xóa/đổi tên bảng hoặc cột dùng để tính Net Drop/Rename.
type DestructiveDDLOpKind string

const (
	OpCreateTable  DestructiveDDLOpKind = "create_table"
	OpDropTable    DestructiveDDLOpKind = "drop_table"
	OpRenameTable  DestructiveDDLOpKind = "rename_table"
	OpAddColumn    DestructiveDDLOpKind = "add_column"
	OpDropColumn   DestructiveDDLOpKind = "drop_column"
	OpRenameColumn DestructiveDDLOpKind = "rename_column"
)

// DestructiveDDLOp biểu diễn một bước DDL bảng/cột trong chuỗi migration cần đánh giá.
type DestructiveDDLOp struct {
	Kind       DestructiveDDLOpKind
	File       string
	Line       int
	Column     int
	Schema     string
	Table      string
	NewTable   string
	ColName    string
	NewColName string
}

// NetDestructiveKind phân loại thay đổi phá hủy ròng sau khi khử nhiễu nội bộ batch.
type NetDestructiveKind string

const (
	NetDropTable    NetDestructiveKind = "drop_table"
	NetRenameTable  NetDestructiveKind = "rename_table"
	NetDropColumn   NetDestructiveKind = "drop_column"
	NetRenameColumn NetDestructiveKind = "rename_column"
)

// NetDestructiveChange mô tả một bảng hoặc cột đã tồn tại trước đợt migration bị xóa hoặc đổi tên ở trạng thái cuối.
type NetDestructiveChange struct {
	Kind      NetDestructiveKind
	File      string
	Line      int
	Column    int
	Schema    string
	OldTable  string
	NewTable  string
	OldColumn string
	NewColumn string
}

// StaleRefSourceKind nguồn phát hiện tham chiếu tồn đọng cho NG-DB-DRZ-005.
type StaleRefSourceKind string

const (
	StaleSourceSnapshot     StaleRefSourceKind = "snapshot"
	StaleSourceSchemaObject StaleRefSourceKind = "schema_object"
	StaleSourceTypeScript   StaleRefSourceKind = "typescript"
)

// SnapshotTableRef ảnh chiếu tối giản của một bảng trong snapshot mới nhất để đối soát tham chiếu tồn đọng.
type SnapshotTableRef struct {
	Schema            string
	Name              string
	Columns           []string
	IndexColumns      map[string][]string
	ConstraintColumns map[string][]string
}

// SnapshotRefModel tập hợp bảng của snapshot mới nhất (DTO miền thuần, không import net-state-drift).
type SnapshotRefModel struct {
	Tables map[string]SnapshotTableRef
}

// RemainingRefItem mô tả chỉ mục hoặc ràng buộc còn sống ở cuối kế hoạch DDL.
type RemainingRefItem struct {
	Kind       string
	Name       string
	Schema     string
	Table      string
	Columns    []string
	RefSchema  string
	RefTable   string
	RefColumns []string
	File       string
	Line       int
}

// TSStaticReference tham chiếu tĩnh đến bảng/cột trích từ mã nguồn TypeScript (cung cấp bởi E2-S3-T4).
type TSStaticReference struct {
	File          string
	Line          int
	Column        int
	Schema        string
	TableName     string
	PropertyName  string
	SQLColumnName string
}

// TSDynamicQueryRef câu truy vấn động (sql.raw / execute / template động) chạm bảng trong mã TypeScript (TC-025).
type TSDynamicQueryRef struct {
	File             string
	Line             int
	Column           int
	Construct        string
	ReferencedTables []string
}

// StaleRefEvalInput dữ liệu đầu vào tổng hợp cho bộ đánh giá tham chiếu tồn đọng NG-DB-DRZ-005.
type StaleRefEvalInput struct {
	DDLChanges          []DestructiveDDLOp
	LatestSnapshot      *SnapshotRefModel
	RemainingSchemaRefs []RemainingRefItem
	TSStaticReferences  []TSStaticReference
	TSDynamicQueryRefs  []TSDynamicQueryRef
}

// StaleRefViolation vi phạm tham chiếu tĩnh tồn đọng tới bảng/cột bị DROP/RENAME (ánh xạ severity: error).
type StaleRefViolation struct {
	Source              StaleRefSourceKind
	ChangeKind          NetDestructiveKind
	File                string
	Line                int
	Column              int
	Schema              string
	OldTable            string
	NewTable            string
	OldColumn           string
	NewColumn           string
	ReferencingObject   string
	NeedsExpandContract bool
}

// DomainDynamicRefGap khoảng trống phủ cho truy vấn động trên bảng chịu tác động (category: dynamicQueryRef).
type DomainDynamicRefGap struct {
	Category  string
	File      string
	Line      int
	Column    int
	Construct string
	Table     string
}

// RollingDeployAdvisory cảnh báo triển khai cuốn chiếu 2 pha (expand-and-contract) khi đã sạch tham chiếu tĩnh.
type RollingDeployAdvisory struct {
	ChangeKind NetDestructiveKind
	File       string
	Line       int
	Column     int
	Schema     string
	OldTable   string
	NewTable   string
	OldColumn  string
	NewColumn  string
}

// StaleRefEvalResult kết quả đánh giá tham chiếu tồn đọng và cảnh báo rolling deploy.
type StaleRefEvalResult struct {
	NetChanges              []NetDestructiveChange
	Violations              []StaleRefViolation
	DynamicRefGaps          []DomainDynamicRefGap
	RollingDeployAdvisories []RollingDeployAdvisory
}
