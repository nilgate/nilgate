package application

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

type mockMigrationRepo struct {
	curRes      SnapshotLoadResult
	curErr      error
	baseRes     SnapshotLoadResult
	baseErr     error
	outOfBand   []string
	outErr      error
	curCalls    int
	baseCalls   int
	outCalls    int
	lastBaseRef string
}

func (m *mockMigrationRepo) LoadCurrent(_ context.Context, _ string, _ domain.ORMProfile) (SnapshotLoadResult, error) {
	m.curCalls++
	return m.curRes, m.curErr
}

func (m *mockMigrationRepo) LoadBaseline(_ context.Context, baseRef, _ string, _ domain.ORMProfile) (SnapshotLoadResult, error) {
	m.baseCalls++
	m.lastBaseRef = baseRef
	return m.baseRes, m.baseErr
}

func (m *mockMigrationRepo) ListOutOfBandSQL(_ context.Context, _ string) ([]string, error) {
	m.outCalls++
	return slices.Clone(m.outOfBand), m.outErr
}

func buildValidChain(count int) []domain.MigrationArtifact {
	out := make([]domain.MigrationArtifact, count)
	prev := domain.ZeroPrevID
	for i := range count {
		id := fmt.Sprintf("uuid-%04d", i)
		tag := fmt.Sprintf("%04d_step", i)
		out[i] = domain.MigrationArtifact{
			ID:                  id,
			PrevIDs:             []string{prev},
			Idx:                 i,
			Tag:                 tag,
			When:                1700000000000 + int64(i)*1000,
			SQLPath:             fmt.Sprintf("drizzle/%s.sql", tag),
			SQLContentHash:      fmt.Sprintf("sql-hash-%04d", i),
			HasSQL:              true,
			SnapshotPath:        fmt.Sprintf("drizzle/meta/%04d_snapshot.json", i),
			SnapshotContentHash: fmt.Sprintf("snap-hash-%04d", i),
			SnapshotVersion:     "7",
			HasSnapshot:         true,
			InJournal:           true,
		}
		prev = id
	}
	return out
}

func TestVerifyMigrationGraph_TC014DiffScope(t *testing.T) {
	t.Run("TC-014: 40 migration baseline + 1 migration mới kiểm toàn đồ thị 41 bước nhưng chỉ đưa 1 tệp mới vào DDLScanTargets", func(t *testing.T) {
		baseChain := buildValidChain(40)
		curChain := buildValidChain(41)
		curChain[40].Tag = "0040_orders"
		curChain[40].SQLPath = "drizzle/0040_orders.sql"

		repo := &mockMigrationRepo{
			baseRes: SnapshotLoadResult{
				Exists: true, DetectedProfile: domain.ProfileDrizzleJournalV0,
				JournalPath: "drizzle/meta/_journal.json",
				Graph:       domain.MigrationGraph{Profile: domain.ProfileDrizzleJournalV0, Artifacts: baseChain},
			},
			curRes: SnapshotLoadResult{
				Exists: true, DetectedProfile: domain.ProfileDrizzleJournalV0,
				JournalPath: "drizzle/meta/_journal.json",
				Graph:       domain.MigrationGraph{Profile: domain.ProfileDrizzleJournalV0, Artifacts: curChain},
			},
			outOfBand: []string{"sql/hotfix/001_unchanged.sql", "sql/hotfix/002_new.sql"},
		}

		uc := NewVerifyMigrationGraph(repo)
		got := uc.Execute(context.Background(), VerifyGraphInput{
			MigrationsDir: "drizzle",
			OutOfBandDir:  "sql/hotfix",
			BaseRef:       "origin/main",
			HasDiffScope:  true,
			Changes: []domain.HistoryFileChange{
				{Op: domain.ChangeAdded, Path: "drizzle/0040_orders.sql"},
				{Op: domain.ChangeAdded, Path: "drizzle/meta/0040_snapshot.json"},
				{Op: domain.ChangeModified, Path: "drizzle/meta/_journal.json"},
				{Op: domain.ChangeAdded, Path: "sql/hotfix/002_new.sql"},
			},
		})

		if got.Incomplete || !got.MigrationDirExists || !got.GraphResult.Valid {
			t.Fatalf("TC-014 phải hợp lệ và không INCOMPLETE: %+v", got)
		}
		if len(got.GraphResult.Ordered) != 41 {
			t.Fatalf("kỳ vọng toàn đồ thị 41 bước được kiểm tra, nhận %d", len(got.GraphResult.Ordered))
		}
		if len(got.HistoryViolations) != 0 {
			t.Fatalf("TC-014 không được có vi phạm lịch sử, nhận %+v", got.HistoryViolations)
		}
		if !slices.Equal(got.DDLScanTargets, []string{"drizzle/0040_orders.sql"}) {
			t.Fatalf("DDLScanTargets sai: nhận %v, kỳ vọng chỉ [drizzle/0040_orders.sql]", got.DDLScanTargets)
		}
		if !slices.Equal(got.OutOfBandTargets, []string{"sql/hotfix/002_new.sql"}) {
			t.Fatalf("OutOfBandTargets sai: nhận %v", got.OutOfBandTargets)
		}
	})
}

func TestVerifyMigrationGraph_TC015HistoryTamperAndCRLF(t *testing.T) {
	t.Run("TC-015: bắt xóa/đổi tên/sửa baseline, loại tệp D và tệp chỉ đổi CRLF<->LF khỏi DDLScanTargets", func(t *testing.T) {
		baseChain := buildValidChain(4)
		curChain := buildValidChain(4)
		curChain[0].HasSQL = false
		curChain[1].SQLPath = "drizzle/0001_renamed.sql"
		curChain[2].SQLContentHash = "sql-hash-0002-tampered"
		// curChain[3] giữ nguyên SQLContentHash -> mô phỏng chỉ đổi CRLF <-> LF.

		repo := &mockMigrationRepo{
			baseRes: SnapshotLoadResult{
				Exists: true, DetectedProfile: domain.ProfileDrizzleJournalV0,
				JournalPath: "drizzle/meta/_journal.json",
				Graph:       domain.MigrationGraph{Artifacts: baseChain},
			},
			curRes: SnapshotLoadResult{
				Exists: true, DetectedProfile: domain.ProfileDrizzleJournalV0,
				JournalPath: "drizzle/meta/_journal.json",
				Graph:       domain.MigrationGraph{Artifacts: curChain},
			},
		}

		got := NewVerifyMigrationGraph(repo).Execute(context.Background(), VerifyGraphInput{
			MigrationsDir: "drizzle",
			BaseRef:       "origin/main",
			HasDiffScope:  true,
			Changes: []domain.HistoryFileChange{
				{Op: domain.ChangeDeleted, Path: "drizzle/0000_step.sql"},
				{Op: domain.ChangeRenamed, OldPath: "drizzle/0001_step.sql", Path: "drizzle/0001_renamed.sql"},
				{Op: domain.ChangeModified, Path: "drizzle/0002_step.sql"},
				{Op: domain.ChangeModified, Path: "drizzle/0003_step.sql"},
			},
			ChangedFiles: []string{"drizzle/0000_step.sql", "drizzle/0003_step.sql"},
		})

		if len(got.HistoryViolations) != 3 {
			t.Fatalf("kỳ vọng đúng 3 vi phạm lịch sử (D/R/M), bỏ qua CRLF, nhận %+v", got.HistoryViolations)
		}
		if slices.Contains(got.DDLScanTargets, "drizzle/0000_step.sql") {
			t.Fatalf("tệp đã xóa (D) không được xuất hiện trong DDLScanTargets: %v", got.DDLScanTargets)
		}
		if slices.Contains(got.DDLScanTargets, "drizzle/0003_step.sql") {
			t.Fatalf("tệp chỉ đổi CRLF<->LF cùng hash không được quet lại trong DDLScanTargets: %v", got.DDLScanTargets)
		}
		wantTargets := []string{"drizzle/0001_renamed.sql", "drizzle/0002_step.sql"}
		if !slices.Equal(got.DDLScanTargets, wantTargets) {
			t.Fatalf("DDLScanTargets không khớp: nhận %v, kỳ vọng %v", got.DDLScanTargets, wantTargets)
		}
	})
}

func TestVerifyMigrationGraph_TC016SplitHead(t *testing.T) {
	t.Run("TC-016: split-head trên Current khiến GraphResult.Valid == false và bắt ViolationSplitHead", func(t *testing.T) {
		curChain := buildValidChain(3)
		curChain[2].PrevIDs = []string{curChain[0].ID} // rẽ nhánh trùng prevId với bước 1

		repo := &mockMigrationRepo{
			curRes: SnapshotLoadResult{
				Exists: true, DetectedProfile: domain.ProfileDrizzleJournalV0,
				JournalPath: "drizzle/meta/_journal.json",
				Graph:       domain.MigrationGraph{Artifacts: curChain},
			},
		}
		got := NewVerifyMigrationGraph(repo).Execute(context.Background(), VerifyGraphInput{MigrationsDir: "drizzle"})
		if got.Incomplete || got.GraphResult.Valid {
			t.Fatalf("TC-016 phải trả GraphResult.Valid=false và không INCOMPLETE: %+v", got)
		}
		foundSplit := false
		for _, v := range got.GraphResult.Violations {
			if v.Kind == domain.ViolationSplitHead {
				foundSplit = true
			}
		}
		if !foundSplit {
			t.Fatalf("thiếu ViolationSplitHead trong %+v", got.GraphResult.Violations)
		}
	})
}
