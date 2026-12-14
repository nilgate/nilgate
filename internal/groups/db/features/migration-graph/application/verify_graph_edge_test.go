package application

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

func TestVerifyMigrationGraph_TC018AndFailClosed(t *testing.T) {
	t.Run("TC-018: snapshot.version 99, lỗi port, ctx hủy, repo nil và profile v1 đều trả INCOMPLETE fail-closed", func(t *testing.T) {
		// 1. repo == nil
		nilOut := NewVerifyMigrationGraph(nil).Execute(context.Background(), VerifyGraphInput{})
		if !nilOut.Incomplete || len(nilOut.IncompleteDiagnostics) == 0 || nilOut.IncompleteDiagnostics[0].Kind != ReasonRepositoryReadFailed {
			t.Fatalf("repo nil phải trả INCOMPLETE: %+v", nilOut)
		}

		// 2. ctx canceled
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		cancelOut := NewVerifyMigrationGraph(&mockMigrationRepo{}).Execute(canceledCtx, VerifyGraphInput{})
		if !cancelOut.Incomplete || len(cancelOut.IncompleteDiagnostics) == 0 || cancelOut.IncompleteDiagnostics[0].Kind != ReasonContextCanceled {
			t.Fatalf("ctx hủy phải trả INCOMPLETE ReasonContextCanceled: %+v", cancelOut)
		}

		// 3. snapshot.version == "99" (TC-018)
		v99Repo := &mockMigrationRepo{
			curRes: SnapshotLoadResult{
				Exists: true,
				UnsupportedMetadata: &MetadataDiagnostic{
					Kind: ReasonUnsupportedSnapshotVersion, File: "drizzle/meta/0001_snapshot.json", Version: "99",
				},
			},
		}
		v99Out := NewVerifyMigrationGraph(v99Repo).Execute(context.Background(), VerifyGraphInput{MigrationsDir: "drizzle"})
		if !v99Out.Incomplete || len(v99Out.IncompleteDiagnostics) != 1 || v99Out.IncompleteDiagnostics[0].Version != "99" {
			t.Fatalf("TC-018 phải trả INCOMPLETE với version=99: %+v", v99Out)
		}

		// 4. Lỗi LoadCurrent / LoadBaseline / ListOutOfBandSQL không rò raw error.
		errRepo := &mockMigrationRepo{
			curErr:  errors.New("secret raw error payload"),
			baseErr: errors.New("secret base error"),
			outErr:  errors.New("secret out-of-band error"),
		}
		errOut := NewVerifyMigrationGraph(errRepo).Execute(context.Background(), VerifyGraphInput{
			MigrationsDir: "drizzle", OutOfBandDir: "sql/oob", BaseRef: "origin/main",
		})
		if !errOut.Incomplete || len(errOut.IncompleteDiagnostics) < 3 {
			t.Fatalf("lỗi port phải gom đủ IncompleteDiagnostics: %+v", errOut)
		}

		// 5. Profile drizzle-dag-v1 hợp lệ đã mở -> PASS; profile lạ -> fail-closed INCOMPLETE.
		v1Repo := &mockMigrationRepo{curRes: SnapshotLoadResult{
			Exists: true, DetectedProfile: domain.ProfileDrizzleDAGV1,
			Graph: domain.MigrationGraph{Profile: domain.ProfileDrizzleDAGV1, Artifacts: buildValidChain(1)},
		}}
		v1Out := NewVerifyMigrationGraph(v1Repo).Execute(context.Background(), VerifyGraphInput{MigrationsDir: "drizzle"})
		if v1Out.Incomplete || !v1Out.GraphResult.Valid || v1Out.ResolvedProfile != domain.ProfileDrizzleDAGV1 {
			t.Fatalf("drizzle-dag-v1 hợp lệ phải PASS không INCOMPLETE: %+v", v1Out)
		}
		unknownOut := NewVerifyMigrationGraph(&mockMigrationRepo{curRes: SnapshotLoadResult{Exists: true}}).Execute(
			context.Background(), VerifyGraphInput{MigrationsDir: "drizzle", ORMProfile: domain.ORMProfile("unknown-orm-v9")},
		)
		if !unknownOut.Incomplete || len(unknownOut.IncompleteDiagnostics) != 1 || unknownOut.IncompleteDiagnostics[0].Kind != ReasonUnsupportedORMProfile {
			t.Fatalf("ormProfile chưa hỗ trợ phải fail-closed INCOMPLETE: %+v", unknownOut)
		}
	})
}

func TestVerifyMigrationGraph_FullScanOutOfBandAndWipedDir(t *testing.T) {
	t.Run("full scan (HasDiffScope=false) trả đủ tệp SQL theo thứ tự topo cùng toàn bộ OutOfBandTargets", func(t *testing.T) {
		curChain := buildValidChain(3)
		// Đảo thứ tự đầu vào để chứng minh DDLScanTargets tuân theo thứ tự topo 0 -> 1 -> 2.
		shuffled := []domain.MigrationArtifact{curChain[2], curChain[0], curChain[1]}
		repo := &mockMigrationRepo{
			curRes: SnapshotLoadResult{
				Exists: true, DetectedProfile: domain.ProfileDrizzleJournalV0,
				JournalPath: "drizzle/meta/_journal.json",
				Graph:       domain.MigrationGraph{Artifacts: shuffled},
			},
			outOfBand: []string{"sql/oob/b.sql", "sql/oob/a.sql"},
		}
		got := NewVerifyMigrationGraph(repo).Execute(context.Background(), VerifyGraphInput{
			MigrationsDir: "drizzle", OutOfBandDir: "sql/oob", HasDiffScope: false,
		})
		wantSQL := []string{"drizzle/0000_step.sql", "drizzle/0001_step.sql", "drizzle/0002_step.sql"}
		if got.Incomplete || !got.GraphResult.Valid || !slices.Equal(got.DDLScanTargets, wantSQL) {
			t.Fatalf("full scan DDLScanTargets sai: %+v", got)
		}
		if !slices.Equal(got.OutOfBandTargets, []string{"sql/oob/a.sql", "sql/oob/b.sql"}) {
			t.Fatalf("full scan OutOfBandTargets phải được sort tất định: %v", got.OutOfBandTargets)
		}
	})

	t.Run("repo chưa có migrationsDir (!cur.Exists && !base.Exists) trả PASS, còn PR xóa sạch drizzle/ bị bắt history_deleted", func(t *testing.T) {
		emptyRepo := &mockMigrationRepo{outOfBand: []string{"sql/oob/01.sql"}}
		emptyOut := NewVerifyMigrationGraph(emptyRepo).Execute(context.Background(), VerifyGraphInput{
			MigrationsDir: "drizzle", OutOfBandDir: "sql/oob", BaseRef: "origin/main", HasDiffScope: false,
		})
		if emptyOut.Incomplete || emptyOut.MigrationDirExists || !emptyOut.GraphResult.Valid || len(emptyOut.HistoryViolations) != 0 {
			t.Fatalf("repo chưa có migration phải PASS sạch: %+v", emptyOut)
		}
		if !slices.Equal(emptyOut.OutOfBandTargets, []string{"sql/oob/01.sql"}) {
			t.Fatalf("vẫn phải giữ OutOfBandTargets khi chưa có migrationsDir: %v", emptyOut.OutOfBandTargets)
		}

		// PR xóa sạch toàn bộ thư mục drizzle/ (base.Exists == true && !cur.Exists).
		baseChain := buildValidChain(2)
		wipedRepo := &mockMigrationRepo{
			baseRes: SnapshotLoadResult{
				Exists: true, DetectedProfile: domain.ProfileDrizzleJournalV0,
				JournalPath: "drizzle/meta/_journal.json",
				Graph:       domain.MigrationGraph{Artifacts: baseChain},
			},
			curRes: SnapshotLoadResult{Exists: false},
		}
		wipedOut := NewVerifyMigrationGraph(wipedRepo).Execute(context.Background(), VerifyGraphInput{
			MigrationsDir: "drizzle", BaseRef: "origin/main", HasDiffScope: true,
			Changes: []domain.HistoryFileChange{
				{Op: domain.ChangeDeleted, Path: "drizzle/0000_step.sql"},
				{Op: domain.ChangeDeleted, Path: "drizzle/0001_step.sql"},
				{Op: domain.ChangeDeleted, Path: "drizzle/meta/_journal.json"},
			},
		})
		if len(wipedOut.HistoryViolations) < 3 || len(wipedOut.DDLScanTargets) != 0 {
			t.Fatalf("xóa sạch thư mục baseline phải bắt đủ history_deleted và 0 DDLScanTargets: %+v", wipedOut)
		}
	})
}
