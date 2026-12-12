package application

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

func makeV1Node(idx int, id string, prevIDs []string, tag string) domain.MigrationArtifact {
	return domain.MigrationArtifact{
		ID:                  id,
		PrevIDs:             prevIDs,
		Idx:                 idx,
		Tag:                 tag,
		SQLPath:             fmt.Sprintf("drizzle/%s/migration.sql", tag),
		SQLContentHash:      fmt.Sprintf("sha256:sql-%s", id),
		HasSQL:              true,
		SnapshotPath:        fmt.Sprintf("drizzle/%s/snapshot.json", tag),
		SnapshotContentHash: fmt.Sprintf("sha256:snap-%s", id),
		SnapshotVersion:     "8",
		HasSnapshot:         true,
		InJournal:           false,
	}
}

func v1TrackedOf(arts []domain.MigrationArtifact) []string {
	out := make([]string, 0, len(arts)*2)
	for _, a := range arts {
		out = append(out, a.SQLPath, a.SnapshotPath)
	}
	slices.Sort(out)
	return out
}

func hasGraphViolationKind(vs []domain.GraphViolation, kind domain.ViolationKind) bool {
	for _, v := range vs {
		if v.Kind == kind {
			return true
		}
	}
	return false
}

func hasHistoryViolationKind(vs []domain.HistoryViolation, kind domain.HistoryViolationKind) bool {
	for _, v := range vs {
		if v.Kind == kind {
			return true
		}
	}
	return false
}

func TestMultiProfile_DAGV1ParallelMergeAndDiffScopeTC017(t *testing.T) {
	t.Run("TC-017: nhánh merge v1 hợp lệ trên PR chỉ quét đúng migration.sql mới, 0 split-head", func(t *testing.T) {
		baseArts := []domain.MigrationArtifact{
			makeV1Node(0, "id-root", []string{domain.ZeroPrevID}, "20260401_init_accounts"),
			makeV1Node(1, "id-branch-a", []string{"id-root"}, "20260405_add_payments"),
			makeV1Node(2, "id-branch-b", []string{"id-root"}, "20260406_add_invoices"),
		}
		mergeNode := makeV1Node(3, "id-merge", []string{"id-branch-a", "id-branch-b"}, "20260410_merge_checkout")
		curArts := append(slices.Clone(baseArts), mergeNode)

		repo := &mockMigrationRepo{
			baseRes: SnapshotLoadResult{
				Exists: true, DetectedProfile: domain.ProfileDrizzleDAGV1,
				Graph:        domain.MigrationGraph{Profile: domain.ProfileDrizzleDAGV1, Artifacts: baseArts},
				TrackedFiles: v1TrackedOf(baseArts),
			},
			curRes: SnapshotLoadResult{
				Exists: true, DetectedProfile: domain.ProfileDrizzleDAGV1,
				Graph:        domain.MigrationGraph{Profile: domain.ProfileDrizzleDAGV1, Artifacts: curArts},
				TrackedFiles: v1TrackedOf(curArts),
			},
		}
		out := NewVerifyMigrationGraph(repo).Execute(context.Background(), VerifyGraphInput{
			MigrationsDir: "drizzle", BaseRef: "origin/main", HasDiffScope: true,
			Changes: []domain.HistoryFileChange{
				{Op: domain.ChangeAdded, Path: mergeNode.SQLPath},
				{Op: domain.ChangeAdded, Path: mergeNode.SnapshotPath},
			},
		})
		if out.Incomplete || out.ResolvedProfile != domain.ProfileDrizzleDAGV1 || !out.GraphResult.Valid {
			t.Fatalf("nhánh merge v1 hợp lệ phải PASS không INCOMPLETE: %+v", out)
		}
		if len(out.GraphResult.Ordered) != 4 || len(out.HistoryViolations) != 0 {
			t.Fatalf("Ordered phải đủ 4 nút và 0 lỗi lịch sử: ordered=%d hist=%+v", len(out.GraphResult.Ordered), out.HistoryViolations)
		}
		if !slices.Equal(out.DDLScanTargets, []string{mergeNode.SQLPath}) {
			t.Fatalf("PR diff scope chỉ được quét migration.sql của nút merge: nhận %v", out.DDLScanTargets)
		}
	})

	t.Run("TC-017: chu trình Kahn trên drizzle-dag-v1 bị bắt ViolationCycle", func(t *testing.T) {
		cycArts := []domain.MigrationArtifact{
			makeV1Node(0, "id-root", []string{domain.ZeroPrevID}, "20260401_root"),
			makeV1Node(1, "id-cyc-a", []string{"id-cyc-b"}, "20260402_cyc_a"),
			makeV1Node(2, "id-cyc-b", []string{"id-cyc-a"}, "20260403_cyc_b"),
		}
		repo := &mockMigrationRepo{
			curRes: SnapshotLoadResult{
				Exists: true, DetectedProfile: domain.ProfileDrizzleDAGV1,
				Graph: domain.MigrationGraph{Profile: domain.ProfileDrizzleDAGV1, Artifacts: cycArts},
			},
		}
		out := NewVerifyMigrationGraph(repo).Execute(context.Background(), VerifyGraphInput{MigrationsDir: "drizzle"})
		if out.Incomplete || out.GraphResult.Valid || !hasGraphViolationKind(out.GraphResult.Violations, domain.ViolationCycle) {
			t.Fatalf("chu trình trên v1 phải báo ViolationCycle: %+v", out)
		}
	})
}

func v1LoadResult(arts []domain.MigrationArtifact) SnapshotLoadResult {
	return SnapshotLoadResult{
		Exists: true, DetectedProfile: domain.ProfileDrizzleDAGV1,
		Graph:        domain.MigrationGraph{Profile: domain.ProfileDrizzleDAGV1, Artifacts: arts},
		TrackedFiles: v1TrackedOf(arts),
	}
}

func TestMultiProfile_DAGV1BrokenParentAndHistoryGuardOSS(t *testing.T) {
	t.Run("mẫu OSS v1 xóa nút cha bắt cả ViolationMissingParent và HistoryViolationDeleted", func(t *testing.T) {
		root := makeV1Node(0, "id-root", []string{domain.ZeroPrevID}, "20260401_init")
		branchA := makeV1Node(1, "id-branch-a", []string{"id-root"}, "20260402_branch_a")
		child := makeV1Node(2, "id-child", []string{"id-branch-a"}, "20260403_child")

		repo := &mockMigrationRepo{
			baseRes: v1LoadResult([]domain.MigrationArtifact{root, branchA}),
			curRes:  v1LoadResult([]domain.MigrationArtifact{root, child}),
		}
		out := NewVerifyMigrationGraph(repo).Execute(context.Background(), VerifyGraphInput{
			MigrationsDir: "drizzle", BaseRef: "origin/main", HasDiffScope: true,
			Changes: []domain.HistoryFileChange{
				{Op: domain.ChangeDeleted, Path: branchA.SQLPath},
				{Op: domain.ChangeDeleted, Path: branchA.SnapshotPath},
			},
		})
		if out.Incomplete || !hasGraphViolationKind(out.GraphResult.Violations, domain.ViolationMissingParent) {
			t.Fatalf("xóa cha phải bắt ViolationMissingParent: %+v", out)
		}
		if !hasHistoryViolationKind(out.HistoryViolations, domain.HistoryViolationDeleted) {
			t.Fatalf("xóa tệp baseline v1 phải bắt HistoryViolationDeleted: %+v", out.HistoryViolations)
		}
	})

	t.Run("sửa nội dung migration.sql hoặc snapshot.json đã merge trên baseline v1 bắt HistoryViolationModified", func(t *testing.T) {
		baseRoot := makeV1Node(0, "id-root", []string{domain.ZeroPrevID}, "20260401_init")
		modRoot := baseRoot
		modRoot.SQLContentHash, modRoot.SnapshotContentHash = "sha256:tampered-sql", "sha256:tampered-snap"

		repo := &mockMigrationRepo{
			baseRes: v1LoadResult([]domain.MigrationArtifact{baseRoot}),
			curRes:  v1LoadResult([]domain.MigrationArtifact{modRoot}),
		}
		out := NewVerifyMigrationGraph(repo).Execute(context.Background(), VerifyGraphInput{
			MigrationsDir: "drizzle", BaseRef: "origin/main", HasDiffScope: true,
		})
		if out.Incomplete || !hasHistoryViolationKind(out.HistoryViolations, domain.HistoryViolationModified) {
			t.Fatalf("sửa lịch sử baseline v1 (JournalPath rỗng) phải bắt HistoryViolationModified: %+v", out.HistoryViolations)
		}
	})
}

func TestMultiProfile_V0SplitHeadRegressionTC018AndNFR8(t *testing.T) {
	t.Run("TC-016 hồi quy v0: 2 nhánh song song cùng trỏ root bắt ViolationSplitHead đối lập với v1", func(t *testing.T) {
		v0Arts := buildValidChain(3)
		v0Arts[2].PrevIDs = []string{v0Arts[0].ID}
		repo := &mockMigrationRepo{
			curRes: SnapshotLoadResult{
				Exists: true, DetectedProfile: domain.ProfileDrizzleJournalV0,
				JournalPath: "drizzle/meta/_journal.json",
				Graph:       domain.MigrationGraph{Profile: domain.ProfileDrizzleJournalV0, Artifacts: v0Arts},
			},
		}
		out := NewVerifyMigrationGraph(repo).Execute(context.Background(), VerifyGraphInput{MigrationsDir: "drizzle"})
		if out.Incomplete || out.GraphResult.Valid || !hasGraphViolationKind(out.GraphResult.Violations, domain.ViolationSplitHead) {
			t.Fatalf("v0 có 2 nhánh song song phải bắt ViolationSplitHead: %+v", out)
		}
	})

	t.Run("TC-018 trên cả v0 & v1 và tính tất định NFR-8 trên diamond DAG 6 nút", func(t *testing.T) {
		for _, prof := range []domain.ORMProfile{domain.ProfileDrizzleJournalV0, domain.ProfileDrizzleDAGV1} {
			repo := &mockMigrationRepo{curRes: SnapshotLoadResult{
				Exists: true, DetectedProfile: prof,
				UnsupportedMetadata: &MetadataDiagnostic{Kind: ReasonUnsupportedSnapshotVersion, File: "drizzle/snap.json", Version: "99"},
			}}
			out := NewVerifyMigrationGraph(repo).Execute(context.Background(), VerifyGraphInput{MigrationsDir: "drizzle"})
			if !out.Incomplete || len(out.IncompleteDiagnostics) != 1 || out.IncompleteDiagnostics[0].Kind != ReasonUnsupportedSnapshotVersion {
				t.Fatalf("TC-018 trên %s phải trả INCOMPLETE ReasonUnsupportedSnapshotVersion: %+v", prof, out)
			}
		}

		diamond := []domain.MigrationArtifact{
			makeV1Node(0, "n0", []string{domain.ZeroPrevID}, "00_root"),
			makeV1Node(1, "n1", []string{"n0"}, "01_a"),
			makeV1Node(2, "n2", []string{"n0"}, "02_b"),
			makeV1Node(3, "n3", []string{"n0"}, "03_c"),
			makeV1Node(4, "n4", []string{"n1", "n2"}, "04_join_ab"),
			makeV1Node(5, "n5", []string{"n4", "n3"}, "05_join_all"),
		}
		shuffled := []domain.MigrationArtifact{diamond[5], diamond[2], diamond[4], diamond[0], diamond[3], diamond[1]}
		runDiamond := func(arts []domain.MigrationArtifact) VerifyGraphOutput {
			return NewVerifyMigrationGraph(&mockMigrationRepo{curRes: SnapshotLoadResult{
				Exists: true, DetectedProfile: domain.ProfileDrizzleDAGV1,
				Graph: domain.MigrationGraph{Profile: domain.ProfileDrizzleDAGV1, Artifacts: arts},
			}}).Execute(context.Background(), VerifyGraphInput{MigrationsDir: "drizzle"})
		}
		outA, outB := runDiamond(diamond), runDiamond(shuffled)
		if !outA.GraphResult.Valid || !outB.GraphResult.Valid || !slices.Equal(outA.DDLScanTargets, outB.DDLScanTargets) {
			t.Fatalf("NFR-8 diamond DAG không tất định: A=%v B=%v", outA.DDLScanTargets, outB.DDLScanTargets)
		}
	})
}
