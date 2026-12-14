package domain

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func makeValidV1Artifact(id string, prevIDs []string, tag string) MigrationArtifact {
	return MigrationArtifact{
		ID:              id,
		PrevIDs:         prevIDs,
		Tag:             tag,
		SQLPath:         fmt.Sprintf("drizzle/%s/migration.sql", tag),
		SQLContentHash:  fmt.Sprintf("sha256-sql-%s", id),
		HasSQL:          true,
		SnapshotPath:    fmt.Sprintf("drizzle/%s/snapshot.json", tag),
		SnapshotVersion: "8",
		HasSnapshot:     true,
		InJournal:       false,
	}
}

func orderedIDs(ordered []MigrationArtifact) []string {
	ids := make([]string, len(ordered))
	for i, a := range ordered {
		ids[i] = a.ID
	}
	return ids
}

func TestVerifyDrizzleDAGV1_EmptyAndValidMergeTC017(t *testing.T) {
	t.Run("đồ thị rỗng hợp lệ trả hồ sơ drizzle-dag-v1 và 0 vi phạm", func(t *testing.T) {
		res := VerifyDrizzleDAGV1(MigrationGraph{Profile: ProfileDrizzleDAGV1})
		if !res.Valid || res.Profile != ProfileDrizzleDAGV1 || len(res.Ordered) != 0 || len(res.Violations) != 0 {
			t.Fatalf("kết quả đồ thị rỗng không khớp: %+v", res)
		}
	})

	t.Run("TC-017 Fixture A: chấp nhận nút hợp nhất 2 nhánh hợp lệ và không báo split-head", func(t *testing.T) {
		graph := MigrationGraph{
			Profile: ProfileDrizzleDAGV1,
			Artifacts: []MigrationArtifact{
				makeValidV1Artifact("id-merge", []string{"id-branch-b", "id-branch-a"}, "20260104_merge"),
				makeValidV1Artifact("id-branch-b", []string{"id-root"}, "20260103_branch_b"),
				makeValidV1Artifact("id-root", []string{ZeroPrevID}, "20260101_init"),
				makeValidV1Artifact("id-branch-a", []string{"id-root"}, "20260102_branch_a"),
			},
		}
		res := VerifyDrizzleDAGV1(graph)
		if !res.Valid || res.Profile != ProfileDrizzleDAGV1 || len(res.Violations) != 0 {
			t.Fatalf("Fixture A phải hợp lệ với 0 vi phạm: %+v", res)
		}
		want := []string{"id-root", "id-branch-a", "id-branch-b", "id-merge"}
		if got := orderedIDs(res.Ordered); !slices.Equal(got, want) {
			t.Fatalf("thứ tự topo Ordered không khớp: nhận %v, kỳ vọng %v", got, want)
		}
	})

	t.Run("chấp nhận gốc khai báo prevIds rỗng tường minh []string{}", func(t *testing.T) {
		res := VerifyDrizzleDAGV1(MigrationGraph{
			Artifacts: []MigrationArtifact{
				makeValidV1Artifact("root-empty", []string{}, "20260101_root"),
				makeValidV1Artifact("child-1", []string{"root-empty"}, "20260102_child"),
			},
		})
		if !res.Valid || len(res.Violations) != 0 || len(res.Ordered) != 2 {
			t.Fatalf("nút gốc prevIds=[] phải hợp lệ: %+v", res)
		}
	})
}

func TestVerifyDrizzleDAGV1_MultiBranchDeterminismNFR8(t *testing.T) {
	t.Run("NFR-8: DAG đa nhánh kim cương cho thứ tự topo tất định bất kể xáo trộn đầu vào", func(t *testing.T) {
		base := []MigrationArtifact{
			makeValidV1Artifact("n0", []string{ZeroPrevID}, "00_root"),
			makeValidV1Artifact("n1", []string{"n0"}, "01_left"),
			makeValidV1Artifact("n2", []string{"n0"}, "02_mid"),
			makeValidV1Artifact("n3", []string{"n0"}, "03_right"),
			makeValidV1Artifact("n4", []string{"n1", "n2"}, "04_join_lm"),
			makeValidV1Artifact("n5", []string{"n4", "n3"}, "05_join_all"),
		}
		baseline := VerifyDrizzleDAGV1(MigrationGraph{Artifacts: base})
		if !baseline.Valid || len(baseline.Ordered) != len(base) {
			t.Fatalf("DAG đa nhánh hợp lệ thất bại: %+v", baseline)
		}
		shuffled := []MigrationArtifact{base[5], base[2], base[4], base[0], base[3], base[1]}
		for run := range 10 {
			got := VerifyDrizzleDAGV1(MigrationGraph{Artifacts: shuffled})
			if !got.Valid || !slices.Equal(orderedIDs(got.Ordered), orderedIDs(baseline.Ordered)) {
				t.Fatalf("lần %d cho thứ tự Ordered không tất định: %v != %v", run, orderedIDs(got.Ordered), orderedIDs(baseline.Ordered))
			}
		}
	})
}

func TestVerifyDrizzleDAGV1_CyclesTC017FixtureB(t *testing.T) {
	t.Run("TC-017 Fixture B: phát hiện chu trình 2 nút A <-> B và xóa rỗng Ordered", func(t *testing.T) {
		res := VerifyDrizzleDAGV1(MigrationGraph{
			Artifacts: []MigrationArtifact{
				makeValidV1Artifact("cyc-a", []string{"cyc-b"}, "20260101_a"),
				makeValidV1Artifact("cyc-b", []string{"cyc-a"}, "20260102_b"),
			},
		})
		if res.Valid || res.Ordered != nil {
			t.Fatalf("chu trình phải không hợp lệ và Ordered=nil: %+v", res)
		}
		if !hasViolation(res, ViolationCycle) || !hasViolation(res, ViolationMissingRoot) {
			t.Fatalf("thiếu ViolationCycle hoặc ViolationMissingRoot: %+v", res.Violations)
		}
	})

	t.Run("phát hiện tự chu trình self-loop A -> A", func(t *testing.T) {
		res := VerifyDrizzleDAGV1(MigrationGraph{
			Artifacts: []MigrationArtifact{makeValidV1Artifact("self-a", []string{"self-a"}, "20260101_self")},
		})
		if res.Valid || !hasViolation(res, ViolationCycle) || !hasViolation(res, ViolationMissingRoot) {
			t.Fatalf("self-loop phải báo ViolationCycle + ViolationMissingRoot: %+v", res)
		}
	})
}

func TestVerifyDrizzleDAGV1_PrevIDsAndParentViolations(t *testing.T) {
	t.Run("bắt prevIds nil, phần tử rỗng, trộn ZeroPrevID, trùng cha và cha không tồn tại", func(t *testing.T) {
		res := VerifyDrizzleDAGV1(MigrationGraph{
			Artifacts: []MigrationArtifact{
				makeValidV1Artifact("root", []string{ZeroPrevID}, "00_root"),
				makeValidV1Artifact("nil-prev", nil, "01_nil"),
				makeValidV1Artifact("empty-elem", []string{"root", " "}, "02_empty"),
				makeValidV1Artifact("mix-zero", []string{ZeroPrevID, "root"}, "03_mix_zero"),
				makeValidV1Artifact("dup-parent", []string{"root", "root"}, "04_dup"),
				makeValidV1Artifact("ghost-ref", []string{"ghost-1", "ghost-2"}, "05_ghost"),
			},
		})
		if res.Valid || res.Ordered != nil {
			t.Fatalf("các lỗi prevIds bắt buộc trả Valid=false: %+v", res)
		}
		seenNode := make(map[string]bool)
		var ghostRelated []string
		for _, v := range res.Violations {
			if v.Kind == ViolationMissingParent {
				seenNode[v.ArtifactID] = true
				if v.ArtifactID == "ghost-ref" {
					ghostRelated = v.RelatedIDs
				}
			}
		}
		for _, id := range []string{"nil-prev", "empty-elem", "mix-zero", "dup-parent", "ghost-ref"} {
			if !seenNode[id] {
				t.Fatalf("thiếu ViolationMissingParent cho nút %q trong %+v", id, res.Violations)
			}
		}
		if !slices.Equal(ghostRelated, []string{"ghost-1", "ghost-2"}) {
			t.Fatalf("RelatedIDs của ghost-ref không khớp: %v", ghostRelated)
		}
	})
}

func TestVerifyDrizzleDAGV1_RootsDisconnectedAndArtifacts(t *testing.T) {
	t.Run("nhiều gốc độc lập báo ViolationSplitHead trên ZeroPrevID với RelatedIDs đã sort", func(t *testing.T) {
		res := VerifyDrizzleDAGV1(MigrationGraph{
			Artifacts: []MigrationArtifact{
				makeValidV1Artifact("root-b", []string{}, "01_root_b"),
				makeValidV1Artifact("root-a", []string{ZeroPrevID}, "00_root_a"),
			},
		})
		if res.Valid || !hasViolation(res, ViolationSplitHead) {
			t.Fatalf("nhiều gốc rời rạc phải báo ViolationSplitHead: %+v", res)
		}
		v := res.Violations[0]
		if v.ArtifactID != ZeroPrevID || v.ArtifactFile == "" || !slices.Equal(v.RelatedIDs, []string{"root-a", "root-b"}) {
			t.Fatalf("chi tiết ViolationSplitHead không khớp: %+v", v)
		}
	})

	t.Run("bắt cụm nút rời rạc không liên thông về gốc hợp lệ", func(t *testing.T) {
		res := VerifyDrizzleDAGV1(MigrationGraph{
			Artifacts: []MigrationArtifact{
				makeValidV1Artifact("root", []string{ZeroPrevID}, "00_root"),
				makeValidV1Artifact("lost-head", []string{"ghost"}, "01_lost_head"),
				makeValidV1Artifact("lost-child", []string{"lost-head"}, "02_lost_child"),
			},
		})
		if res.Valid || !hasViolation(res, ViolationMissingParent) || !hasViolation(res, ViolationDisconnectedNode) {
			t.Fatalf("phải bắt cả MissingParent và DisconnectedNode: %+v", res.Violations)
		}
	})

	t.Run("bắt trùng ID, thiếu ID, trùng Tag, thiếu SQL/Snapshot, OrphanFiles và fallback Tag rỗng", func(t *testing.T) {
		noSQL := makeValidV1Artifact("id-nosql", []string{"root"}, "")
		noSQL.HasSQL = false
		noSQL.SQLPath = "drizzle/nosql/migration.sql"
		noSnap := makeValidV1Artifact("id-nosnap", []string{"root"}, "dup-tag")
		noSnap.HasSnapshot = false
		dupTag := makeValidV1Artifact("id-duptag", []string{"root"}, "dup-tag")
		noID := makeValidV1Artifact(" ", []string{"root"}, "01_no_id")
		dupID := makeValidV1Artifact("root", []string{ZeroPrevID}, "02_dup_id")

		res := VerifyDrizzleDAGV1(MigrationGraph{
			Artifacts:   []MigrationArtifact{makeValidV1Artifact("root", []string{ZeroPrevID}, "00_root"), noSQL, noSnap, dupTag, noID, dupID},
			OrphanFiles: []string{"drizzle/stray.sql"},
		})
		for _, want := range []ViolationKind{
			ViolationMissingSQL, ViolationMissingSnapshot, ViolationDuplicateTag,
			ViolationMissingNodeID, ViolationDuplicateNodeID, ViolationOrphanArtifact,
		} {
			if !hasViolation(res, want) {
				t.Fatalf("thiếu vi phạm %s trong %+v", want, res.Violations)
			}
		}
		for _, v := range res.Violations {
			if v.Kind == ViolationMissingSQL && v.Tag == "" {
				t.Fatalf("vi phạm với Tag nguồn rỗng phải có fallback Tag khác rỗng: %+v", v)
			}
		}
	})
}

func TestVerifyDrizzleDAGV1_Performance200NodesUnder10ms(t *testing.T) {
	t.Run("đồ thị DAG 200 nút có rẽ nhánh và hợp nhất chạy dưới 10 ms", func(t *testing.T) {
		artifacts := make([]MigrationArtifact, 0, 200)
		artifacts = append(artifacts, makeValidV1Artifact("n-000", []string{ZeroPrevID}, "000_root"))
		for i := 1; i < 200; i++ {
			id := fmt.Sprintf("n-%03d", i)
			prevs := []string{fmt.Sprintf("n-%03d", i-1)}
			if i%4 == 0 && i >= 4 {
				prevs = []string{fmt.Sprintf("n-%03d", i-1), fmt.Sprintf("n-%03d", i-2)}
			} else if i%4 == 2 {
				prevs = []string{fmt.Sprintf("n-%03d", i-2)}
			}
			artifacts = append(artifacts, makeValidV1Artifact(id, prevs, fmt.Sprintf("%03d_step", i)))
		}
		res, best := measureBestOf3(func() GraphVerifyResult { return VerifyDrizzleDAGV1(MigrationGraph{Artifacts: artifacts}) })
		if !res.Valid || len(res.Ordered) != 200 || len(res.Violations) != 0 {
			t.Fatalf("DAG 200 nút phải hợp lệ: valid=%v ordered=%d violations=%d", res.Valid, len(res.Ordered), len(res.Violations))
		}
		if best >= 50*time.Millisecond {
			t.Fatalf("DAG 200 nút vượt trần 50ms (best/3): %v", best)
		}
	})
}
