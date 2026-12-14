package domain

import (
	"fmt"
	"testing"
	"time"
)

const (
	graphPerfBudgetNs    = int64(50 * time.Millisecond)
	graphHeapBudgetBytes = int64(16 * 1024 * 1024)
)

func buildBenchV0Graph200() MigrationGraph {
	artifacts := make([]MigrationArtifact, 200)
	prev := ZeroPrevID
	for i := range 200 {
		id := fmt.Sprintf("v0-node-%04d", i)
		artifacts[i] = MigrationArtifact{
			ID: id, PrevIDs: []string{prev}, Idx: i, Tag: fmt.Sprintf("%04d_step", i),
			When: 1700000000000 + int64(i)*1000, SQLPath: fmt.Sprintf("drizzle/%04d_step.sql", i),
			SQLContentHash: fmt.Sprintf("sha256:sql-%04d", i), HasSQL: true,
			SnapshotPath:        fmt.Sprintf("drizzle/meta/%04d_snapshot.json", i),
			SnapshotContentHash: fmt.Sprintf("sha256:snap-%04d", i), SnapshotVersion: "7",
			HasSnapshot: true, InJournal: true,
		}
		prev = id
	}
	return MigrationGraph{Profile: ProfileDrizzleJournalV0, Artifacts: artifacts}
}

func buildBenchDAGV1Graph200() MigrationGraph {
	artifacts := make([]MigrationArtifact, 0, 200)
	artifacts = append(artifacts, MigrationArtifact{
		ID: "v1-000", PrevIDs: []string{ZeroPrevID}, Idx: 0, Tag: "20260100_root",
		SQLPath: "drizzle/20260100_root/migration.sql", SQLContentHash: "sha256:sql-000", HasSQL: true,
		SnapshotPath: "drizzle/20260100_root/snapshot.json", SnapshotContentHash: "sha256:snap-000",
		SnapshotVersion: "8", HasSnapshot: true,
	})
	for i := 1; i < 200; i++ {
		id := fmt.Sprintf("v1-%03d", i)
		prevs := []string{fmt.Sprintf("v1-%03d", i-1)}
		if i <= 198 && i%3 == 0 {
			prevs = []string{fmt.Sprintf("v1-%03d", i-1), fmt.Sprintf("v1-%03d", i-2)}
		} else if i <= 198 && i%3 == 2 {
			prevs = []string{fmt.Sprintf("v1-%03d", i-2)}
		}
		tag := fmt.Sprintf("2026%04d_step", i)
		artifacts = append(artifacts, MigrationArtifact{
			ID: id, PrevIDs: prevs, Idx: i, Tag: tag,
			SQLPath: fmt.Sprintf("drizzle/%s/migration.sql", tag), SQLContentHash: fmt.Sprintf("sha256:sql-%03d", i),
			HasSQL: true, SnapshotPath: fmt.Sprintf("drizzle/%s/snapshot.json", tag),
			SnapshotContentHash: fmt.Sprintf("sha256:snap-%03d", i), SnapshotVersion: "8", HasSnapshot: true,
		})
	}
	return MigrationGraph{Profile: ProfileDrizzleDAGV1, Artifacts: artifacts}
}

// BenchmarkVerifyJournalV0_200Steps đo hiệu năng kiểm tra đồ thị v0 tuyến tính 200 bước.
func BenchmarkVerifyJournalV0_200Steps(b *testing.B) {
	graph := buildBenchV0Graph200()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		res := VerifyJournalV0(graph)
		if !res.Valid || len(res.Ordered) != 200 {
			b.Fatalf("đồ thị v0 200 bước phải hợp lệ: valid=%v ordered=%d", res.Valid, len(res.Ordered))
		}
	}
}

// BenchmarkVerifyDrizzleDAGV1_200StepsMultiBranch đo hiệu năng kiểm tra đồ thị DAG v1 đa nhánh 200 bước.
func BenchmarkVerifyDrizzleDAGV1_200StepsMultiBranch(b *testing.B) {
	graph := buildBenchDAGV1Graph200()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		res := VerifyDrizzleDAGV1(graph)
		if !res.Valid || len(res.Ordered) != 200 {
			b.Fatalf("đồ thị DAG v1 200 bước phải hợp lệ: valid=%v ordered=%d", res.Valid, len(res.Ordered))
		}
	}
}

// BenchmarkCheckHistoryImmutability_200Steps đo hiệu năng đối chiếu bất biến lịch sử 195 baseline + 5 bước mới.
func BenchmarkCheckHistoryImmutability_200Steps(b *testing.B) {
	graph := buildBenchV0Graph200()
	baseline := graph.Artifacts[:195]
	tracked := make([]string, 0, len(baseline)*2)
	for _, a := range baseline {
		tracked = append(tracked, a.SQLPath, a.SnapshotPath)
	}
	in := HistoryGuardInput{
		JournalPath:          "drizzle/meta/_journal.json",
		Baseline:             baseline,
		Current:              graph.Artifacts,
		BaselineTrackedFiles: tracked,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		vs := CheckHistoryImmutability(in)
		if len(vs) != 0 {
			b.Fatalf("lịch sử hợp lệ 200 bước phải có 0 vi phạm, nhận %d", len(vs))
		}
	}
}

func TestDomainGraph200Steps_PerfAndHeapBudget(t *testing.T) {
	cases := []struct {
		name string
		fn   func(*testing.B)
	}{
		{name: "VerifyJournalV0_200Steps", fn: BenchmarkVerifyJournalV0_200Steps},
		{name: "VerifyDrizzleDAGV1_200StepsMultiBranch", fn: BenchmarkVerifyDrizzleDAGV1_200StepsMultiBranch},
		{name: "CheckHistoryImmutability_200Steps", fn: BenchmarkCheckHistoryImmutability_200Steps},
	}
	for _, tc := range cases {
		t.Run("kiểm ngưỡng < 50 ms và < 16 MiB heap cho "+tc.name, func(t *testing.T) {
			res := testing.Benchmark(tc.fn)
			if res.N == 0 {
				t.Fatalf("%s thất bại bên trong benchmark (N=0)", tc.name)
			}
			nsPerOp := res.NsPerOp()
			bytesPerOp := res.AllocedBytesPerOp()
			t.Logf("%s: %.3f ms/op, %.1f KiB/op, %d allocs/op",
				tc.name, float64(nsPerOp)/1e6, float64(bytesPerOp)/1024.0, res.AllocsPerOp())
			if nsPerOp >= graphPerfBudgetNs {
				t.Fatalf("%s vượt ngưỡng 50 ms: %.3f ms/op", tc.name, float64(nsPerOp)/1e6)
			}
			if bytesPerOp >= graphHeapBudgetBytes {
				t.Fatalf("%s vượt ngưỡng 16 MiB heap: %d B/op", tc.name, bytesPerOp)
			}
		})
	}
}
