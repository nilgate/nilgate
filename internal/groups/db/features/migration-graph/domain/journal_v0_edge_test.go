package domain

import (
	"slices"
	"testing"
)

func TestVerifyJournalV0_JournalIdxTagAndArtifacts(t *testing.T) {
	t.Run("bắt trùng Idx, nhảy cóc Idx, Idx âm, thiếu/trùng Tag và thiếu Snapshot", func(t *testing.T) {
		dupIdx := makeValidV0Artifact(0, "id-1", "id-0", "0001_dup_idx")
		gapIdx := makeValidV0Artifact(3, "id-2", "id-1", "")
		gapIdx.HasSnapshot = false
		negIdx := makeValidV0Artifact(-1, "id-3", "id-2", "0000_init")

		res := VerifyJournalV0(MigrationGraph{
			Artifacts: []MigrationArtifact{
				makeValidV0Artifact(0, "id-0", ZeroPrevID, "0000_init"),
				dupIdx,
				gapIdx,
				negIdx,
			},
		})
		for _, want := range []ViolationKind{
			ViolationDuplicateIdx,
			ViolationNonContiguousIdx,
			ViolationMissingTag,
			ViolationDuplicateTag,
			ViolationMissingSnapshot,
		} {
			if !hasViolation(res, want) {
				t.Fatalf("thiếu vi phạm %s trong %+v", want, res.Violations)
			}
		}
	})

	t.Run("bắt thứ tự Idx ngược chiều chuỗi prevId (ViolationIdxOrderMismatch)", func(t *testing.T) {
		// idx 0 lại có prevId trỏ vào idx 1, còn idx 1 mang ZeroPrevID -> chuỗi snapshot ngược chiều _journal.json.
		res := VerifyJournalV0(MigrationGraph{
			Artifacts: []MigrationArtifact{
				makeValidV0Artifact(0, "id-second", "id-first", "0000_second"),
				makeValidV0Artifact(1, "id-first", ZeroPrevID, "0001_first"),
			},
		})
		if res.Valid || !hasViolation(res, ViolationIdxOrderMismatch) {
			t.Fatalf("thứ tự Idx ngược chuỗi prevId phải báo ViolationIdxOrderMismatch: %+v", res)
		}
	})

	t.Run("bắt tệp mồ côi OrphanFiles và MigrationArtifact ngoài journal (!InJournal)", func(t *testing.T) {
		orphanNode := makeValidV0Artifact(9, "id-orphan", "id-0", "0009_orphan")
		orphanNode.InJournal = false
		res := VerifyJournalV0(MigrationGraph{
			Artifacts:   []MigrationArtifact{makeValidV0Artifact(0, "id-0", ZeroPrevID, "0000_init"), orphanNode},
			OrphanFiles: []string{"drizzle/meta/9999_snapshot.json"},
		})
		if res.Valid || !hasViolation(res, ViolationOrphanArtifact) {
			t.Fatalf("tệp/nút mồ côi phải báo ViolationOrphanArtifact: %+v", res)
		}
	})
}

func TestVerifyJournalV0_NodeIDParentCycleAndRoot(t *testing.T) {
	t.Run("bắt thiếu/trùng ID, đa cha v0, thiếu prevId rỗng và thiếu nút cha", func(t *testing.T) {
		noID := makeValidV0Artifact(0, " ", ZeroPrevID, "0000_no_id")
		dupA := makeValidV0Artifact(1, "dup-id", ZeroPrevID, "0001_dup_a")
		dupB := makeValidV0Artifact(2, "dup-id", "missing-parent", "0002_dup_b")
		multiP := makeValidV0Artifact(3, "multi-id", "dup-id", "0003_multi")
		multiP.PrevIDs = []string{"dup-id", "other-id"}
		emptyP := makeValidV0Artifact(4, "empty-p", "", "0004_empty_p")
		emptyP.PrevIDs = nil

		res := VerifyJournalV0(MigrationGraph{
			Artifacts: []MigrationArtifact{noID, dupA, dupB, multiP, emptyP},
		})
		for _, want := range []ViolationKind{
			ViolationMissingNodeID,
			ViolationDuplicateNodeID,
			ViolationInvalidMultiParentV0,
			ViolationMissingParent,
		} {
			if !hasViolation(res, want) {
				t.Fatalf("thiếu vi phạm %s trong %+v", want, res.Violations)
			}
		}
	})

	t.Run("bắt tự chu trình, chu trình 2 nút, thiếu gốc và chu trình tách rời khỏi gốc", func(t *testing.T) {
		selfCycle := VerifyJournalV0(MigrationGraph{
			Artifacts: []MigrationArtifact{makeValidV0Artifact(0, "self", "self", "0000_self")},
		})
		if selfCycle.Valid || !hasViolation(selfCycle, ViolationCycle) || !hasViolation(selfCycle, ViolationMissingRoot) {
			t.Fatalf("tự chu trình phải báo ViolationCycle + ViolationMissingRoot: %+v", selfCycle)
		}

		// Chuỗi gốc hợp lệ 0 -> 1 kèm vòng tách rời A <-> B và nút C nối sau nút thiếu cha.
		mixed := VerifyJournalV0(MigrationGraph{
			Artifacts: []MigrationArtifact{
				makeValidV0Artifact(0, "n0", ZeroPrevID, "0000_root"),
				makeValidV0Artifact(1, "n1", "n0", "0001_child"),
				makeValidV0Artifact(2, "cyc-a", "cyc-b", "0002_cyc_a"),
				makeValidV0Artifact(3, "cyc-b", "cyc-a", "0003_cyc_b"),
				makeValidV0Artifact(4, "lost-head", "ghost-parent", "0004_lost"),
				makeValidV0Artifact(5, "lost-child", "lost-head", "0005_lost_child"),
			},
		})
		for _, want := range []ViolationKind{ViolationCycle, ViolationMissingParent, ViolationDisconnectedNode} {
			if !hasViolation(mixed, want) {
				t.Fatalf("đồ thị hỗn hợp thiếu vi phạm %s: %+v", want, mixed.Violations)
			}
		}
	})
}

func TestVerifyJournalV0_DeterminismNFR8(t *testing.T) {
	t.Run("NFR-8: 10 lần chạy liên tiếp trên đồ thị nhiều lỗi cho danh sách vi phạm giống nhau 100%", func(t *testing.T) {
		bad := MigrationGraph{
			Artifacts: []MigrationArtifact{
				makeValidV0Artifact(2, "b", "a", "0002_b"),
				makeValidV0Artifact(0, "a", ZeroPrevID, "0000_a"),
				makeValidV0Artifact(1, "c", "a", "0001_c"),
				makeValidV0Artifact(4, "d", "ghost", "0004_d"),
			},
			OrphanFiles: []string{"drizzle/meta/z.json", "drizzle/meta/a.json"},
		}
		baseline := VerifyJournalV0(bad)
		if baseline.Valid || len(baseline.Violations) == 0 {
			t.Fatalf("đồ thị mẫu phải có vi phạm: %+v", baseline)
		}
		for run := range 10 {
			got := VerifyJournalV0(bad)
			if !slices.EqualFunc(baseline.Violations, got.Violations, equalViolations) {
				t.Fatalf("lần chạy %d ra thứ tự vi phạm không tất định:\ngot:  %+v\nwant: %+v", run, got.Violations, baseline.Violations)
			}
		}
	})
}

func equalViolations(a, b GraphViolation) bool {
	return a.Kind == b.Kind &&
		a.ArtifactFile == b.ArtifactFile &&
		a.ArtifactID == b.ArtifactID &&
		a.Tag == b.Tag &&
		a.Detail == b.Detail &&
		slices.Equal(a.RelatedIDs, b.RelatedIDs)
}
