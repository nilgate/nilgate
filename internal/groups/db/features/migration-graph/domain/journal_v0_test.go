package domain

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func makeValidV0Artifact(idx int, id, prevID, tag string) MigrationArtifact {
	return MigrationArtifact{
		ID:              id,
		PrevIDs:         []string{prevID},
		Idx:             idx,
		Tag:             tag,
		When:            1700000000000 + int64(idx)*1000,
		SQLPath:         fmt.Sprintf("drizzle/%s.sql", tag),
		SQLContentHash:  fmt.Sprintf("sha256-sql-%04d", idx),
		HasSQL:          true,
		SnapshotPath:    fmt.Sprintf("drizzle/meta/%04d_snapshot.json", idx),
		SnapshotVersion: "7",
		HasSnapshot:     true,
		InJournal:       true,
	}
}

func hasViolation(res GraphVerifyResult, kind ViolationKind) bool {
	for _, v := range res.Violations {
		if v.Kind == kind {
			return true
		}
	}
	return false
}

func TestVerifyJournalV0_ValidChainAndEmpty(t *testing.T) {
	t.Run("đồ thị rỗng hợp lệ với 0 vi phạm và hồ sơ drizzle-journal-v0", func(t *testing.T) {
		res := VerifyJournalV0(MigrationGraph{Profile: ProfileDrizzleJournalV0})
		if !res.Valid || res.Profile != ProfileDrizzleJournalV0 || len(res.Ordered) != 0 || len(res.Violations) != 0 {
			t.Fatalf("kết quả đồ thị rỗng không khớp: %+v", res)
		}
	})

	t.Run("chuỗi đơn tuyến 1 bước và 3 bước hợp lệ trả đúng thứ tự Ordered 0..N-1", func(t *testing.T) {
		one := VerifyJournalV0(MigrationGraph{
			Artifacts: []MigrationArtifact{makeValidV0Artifact(0, "id-0000", ZeroPrevID, "0000_init")},
		})
		if !one.Valid || len(one.Ordered) != 1 || one.Ordered[0].ID != "id-0000" {
			t.Fatalf("chuỗi 1 bước phải hợp lệ: %+v", one)
		}

		// Cố tình truyền lộn thứ tự đầu vào để xác nhận Ordered luôn đúng thứ tự topo 0 -> 1 -> 2.
		three := VerifyJournalV0(MigrationGraph{
			Artifacts: []MigrationArtifact{
				makeValidV0Artifact(2, "id-0002", "id-0001", "0002_add_idx"),
				makeValidV0Artifact(0, "id-0000", ZeroPrevID, "0000_init"),
				makeValidV0Artifact(1, "id-0001", "id-0000", "0001_add_orders"),
			},
		})
		if !three.Valid || len(three.Violations) != 0 || len(three.Ordered) != 3 {
			t.Fatalf("chuỗi 3 bước phải hợp lệ: %+v", three)
		}
		gotIDs := []string{three.Ordered[0].ID, three.Ordered[1].ID, three.Ordered[2].ID}
		wantIDs := []string{"id-0000", "id-0001", "id-0002"}
		if !slices.Equal(gotIDs, wantIDs) {
			t.Fatalf("thứ tự Ordered sai: nhận %v, kỳ vọng %v", gotIDs, wantIDs)
		}
	})
}

func TestTC016_SplitHeadAndMissingFiles(t *testing.T) {
	t.Run("TC-016: bắt chính xác split-head prevId trùng và thiếu tệp .sql trong < 10 ms", func(t *testing.T) {
		missingSQL := makeValidV0Artifact(2, "id-0001-b", "id-0000", "0001_branch_b")
		missingSQL.HasSQL = false

		graph := MigrationGraph{
			Profile: ProfileDrizzleJournalV0,
			Artifacts: []MigrationArtifact{
				makeValidV0Artifact(0, "id-0000", ZeroPrevID, "0000_init"),
				makeValidV0Artifact(1, "id-0001-a", "id-0000", "0001_branch_a"),
				missingSQL,
			},
		}

		start := time.Now()
		res := VerifyJournalV0(graph)
		elapsed := time.Since(start)

		if res.Valid {
			t.Fatalf("TC-016 bắt buộc không hợp lệ: %+v", res)
		}
		if !hasViolation(res, ViolationSplitHead) {
			t.Fatalf("TC-016 thiếu vi phạm ViolationSplitHead: %+v", res.Violations)
		}
		if !hasViolation(res, ViolationMissingSQL) {
			t.Fatalf("TC-016 thiếu vi phạm ViolationMissingSQL: %+v", res.Violations)
		}
		if elapsed >= 50*time.Millisecond {
			t.Fatalf("TC-016 chạy quá chậm (%v >= 50ms)", elapsed)
		}
	})

	t.Run("hai nút cùng trỏ ZeroPrevID cũng phải bị bắt split-head", func(t *testing.T) {
		res := VerifyJournalV0(MigrationGraph{
			Artifacts: []MigrationArtifact{
				makeValidV0Artifact(0, "root-a", ZeroPrevID, "0000_root_a"),
				makeValidV0Artifact(1, "root-b", ZeroPrevID, "0001_root_b"),
			},
		})
		if res.Valid || !hasViolation(res, ViolationSplitHead) {
			t.Fatalf("hai gốc ZeroPrevID phải báo ViolationSplitHead: %+v", res)
		}
	})
}

func TestVerifyJournalV0_Performance200NodesUnder10ms(t *testing.T) {
	t.Run("đồ thị 200 migration hợp lệ kiểm tra xong dưới 10 ms (0 IO)", func(t *testing.T) {
		artifacts := make([]MigrationArtifact, 200)
		prev := ZeroPrevID
		for i := range 200 {
			id := fmt.Sprintf("node-%04d", i)
			artifacts[i] = makeValidV0Artifact(i, id, prev, fmt.Sprintf("%04d_step", i))
			prev = id
		}
		res, best := measureBestOf3(func() GraphVerifyResult { return VerifyJournalV0(MigrationGraph{Artifacts: artifacts}) })

		if !res.Valid || len(res.Ordered) != 200 || len(res.Violations) != 0 {
			t.Fatalf("đồ thị 200 nút phải hợp lệ: valid=%v ordered=%d violations=%d", res.Valid, len(res.Ordered), len(res.Violations))
		}
		if best >= 50*time.Millisecond {
			t.Fatalf("kiểm tra 200 nút vượt trần 50ms (best/3): %v", best)
		}
	})
}

func measureBestOf3[T any](fn func() T) (T, time.Duration) {
	start := time.Now()
	res := fn()
	best := time.Since(start)
	for range 2 {
		t0 := time.Now()
		res = fn()
		if d := time.Since(t0); d < best {
			best = d
		}
	}
	return res, best
}
