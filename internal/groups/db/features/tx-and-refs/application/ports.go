package application

import (
	"context"

	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/domain"
)

// SQLTargetSpec mô tả một tệp SQL mục tiêu (chính hoặc out-of-band) cần kiểm chứng giao dịch và tham chiếu.
type SQLTargetSpec struct {
	Path        string
	StepTag     string
	IsOutOfBand bool
}

// ExtractedSQLFile chứa các lệnh giao dịch và DDL phá hủy đã trích từ AST của một tệp SQL.
type ExtractedSQLFile struct {
	Path              string
	TxStmts           []domain.TxStatementInput
	DDLOps            []domain.DestructiveDDLOp
	PartitionedTables []string
	DroppedTables     []string
	RemainingRefs     []domain.RemainingRefItem
}

// SQLParseFailure mô tả lỗi phân tích cú pháp SQL đã che lọc hoàn toàn (BR-012).
type SQLParseFailure struct {
	File     string
	Line     int
	Column   int
	Category string
}

// TSScanOutput tổng hợp kết quả quét tĩnh mã nguồn TypeScript (0-exec).
type TSScanOutput struct {
	StaticRefs       []domain.TSStaticReference
	DynamicRefs      []domain.TSDynamicQueryRef
	ScannedFileCount int
}

// TxRefsSourcePort là cổng hạ tầng nạp/trích AST SQL và quét tĩnh TypeScript cho use case CheckTxAndReferences.
type TxRefsSourcePort interface {
	LoadAndExtractSQL(ctx context.Context, path string) (ExtractedSQLFile, *SQLParseFailure, error)
	ScanTypeScript(ctx context.Context) (TSScanOutput, error)
}

// CheckTxRefsInput dữ liệu đầu vào cho use case kiểm tra giao dịch và tham chiếu tồn đọng.
type CheckTxRefsInput struct {
	RunnerWrapsInTx        bool
	OutOfBandDir           string
	GroupDDLOpsByStep      bool
	HistorySQLPaths        []string
	TargetFiles            []SQLTargetSpec
	LatestSnapshot         *domain.SnapshotRefModel
	KnownPartitionedTables map[string]bool
}

// TxFileViolation gắn vi phạm giao dịch với StepTag tương ứng để dựng safeFixHint chuẩn tên tệp.
type TxFileViolation struct {
	StepTag   string
	Violation domain.TxViolation
}

// CheckTxRefsOutput kết quả tổng hợp từ máy trạng thái giao dịch và bộ kiểm tham chiếu tồn đọng.
type CheckTxRefsOutput struct {
	OutOfBandDir           string
	KnownPartitionedTables map[string]bool
	TxViolations           []TxFileViolation
	RunnerTxClosedNotes    []domain.RunnerTxClosedNote
	StaleRefResult         domain.StaleRefEvalResult
	ParseFailures          []SQLParseFailure
	SQLSnapshotCovered     bool
	TSSnapshotCovered      bool
	TSScannedFileCount     int
	Incomplete             bool
	IncompleteReasons      []string
}
