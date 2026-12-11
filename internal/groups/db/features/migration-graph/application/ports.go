// Package application điều phối use case kiểm tra đồ thị migration và tách tập tệp quét DDL.
package application

import (
	"context"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

// MetadataReasonKind là allowlist tĩnh phân loại nguyên nhân INCOMPLETE khi đọc siêu dữ liệu (0% raw JSON/SQL).
type MetadataReasonKind string

const (
	ReasonInvalidJSON                MetadataReasonKind = "invalid_metadata_json"
	ReasonUnsupportedSnapshotVersion MetadataReasonKind = "unsupported_snapshot_version"
	ReasonUnsupportedORMProfile      MetadataReasonKind = "unsupported_orm_profile"
	ReasonRepositoryReadFailed       MetadataReasonKind = "repository_read_failed"
	ReasonContextCanceled            MetadataReasonKind = "context_canceled"
)

// MetadataDiagnostic ghi nhận chẩn đoán INCOMPLETE có cấu trúc ở tầng application (0% literal SQL/JSON gốc).
type MetadataDiagnostic struct {
	Kind    MetadataReasonKind
	File    string
	Version string
}

// SnapshotLoadResult là kết quả tải siêu dữ liệu migration từ đĩa hoặc cây Git baseline do adapter hạ tầng trả về.
type SnapshotLoadResult struct {
	Exists              bool
	DetectedProfile     domain.ORMProfile
	JournalPath         string
	Graph               domain.MigrationGraph
	TrackedFiles        []string
	UnsupportedMetadata *MetadataDiagnostic
}

// MigrationRepoPort là cổng phụ thuộc ngược để tầng application đọc trạng thái hiện tại và baseline mà không chạm IO.
type MigrationRepoPort interface {
	LoadCurrent(ctx context.Context, migrationsDir string, profileHint domain.ORMProfile) (SnapshotLoadResult, error)
	LoadBaseline(ctx context.Context, baseRef, migrationsDir string, profileHint domain.ORMProfile) (SnapshotLoadResult, error)
	ListOutOfBandSQL(ctx context.Context, outOfBandDir string) ([]string, error)
}

// VerifyGraphInput chứa tham số đầu vào cho use case VerifyMigrationGraph.
type VerifyGraphInput struct {
	MigrationsDir string
	OutOfBandDir  string
	ORMProfile    domain.ORMProfile
	BaseRef       string
	HasDiffScope  bool
	Changes       []domain.HistoryFileChange
	ChangedFiles  []string
	ApprovedFiles map[string]bool
}

// VerifyGraphOutput gom kết quả kiểm tra đồ thị, lịch sử baseline, danh sách tệp quét DDL và trạng thái INCOMPLETE.
type VerifyGraphOutput struct {
	MigrationDirExists    bool
	ResolvedProfile       domain.ORMProfile
	GraphResult           domain.GraphVerifyResult
	HistoryViolations     []domain.HistoryViolation
	DDLScanTargets        []string
	OutOfBandTargets      []string
	Incomplete            bool
	IncompleteDiagnostics []MetadataDiagnostic
}
