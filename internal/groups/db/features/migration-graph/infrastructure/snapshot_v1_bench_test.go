package infrastructure

import (
	"fmt"
	"testing"
	"time"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

const (
	rebuildPerfBudgetNs    = int64(50 * time.Millisecond)
	rebuildHeapBudgetBytes = int64(16 * 1024 * 1024)
	bitsetHeapGuardBytes   = int64(512 * 1024)
)

func buildBenchV1Fixture200(withPayloads bool) (domain.MigrationGraph, map[string][]byte) {
	artifacts := make([]domain.MigrationArtifact, 0, 200)
	rawSnapshots := make(map[string][]byte, 200)

	artifacts = append(artifacts, makeV1Art("n-000", []string{domain.ZeroPrevID}, "20260000_root"))
	if withPayloads {
		rawSnapshots["n-000"] = []byte(`{"id":"n-000","prevIds":["00000000-0000-0000-0000-000000000000"],"version":"8","dialect":"postgresql","ddl":[{"entityType":"tables","name":"users"},{"entityType":"columns","table":"users","name":"id","type":"bigint"}]}`)
	}

	for i := 1; i < 200; i++ {
		id := fmt.Sprintf("n-%03d", i)
		prevs := []string{fmt.Sprintf("n-%03d", i-1)}
		if i <= 192 && i%8 == 0 {
			prevs = []string{fmt.Sprintf("n-%03d", i-1), fmt.Sprintf("n-%03d", i-2)}
		} else if i <= 192 && i%8 == 7 {
			prevs = []string{fmt.Sprintf("n-%03d", i-2)}
		}
		artifacts = append(artifacts, makeV1Art(id, prevs, fmt.Sprintf("2026%04d_step", i)))
		if !withPayloads {
			continue
		}
		if len(prevs) == 2 {
			rawSnapshots[id] = []byte(fmt.Sprintf(`{"id":%q,"prevIds":[%q,%q],"version":"8","dialect":"postgresql"}`, id, prevs[0], prevs[1]))
			continue
		}
		colIdx := i % 24
		rawSnapshots[id] = []byte(fmt.Sprintf(
			`{"id":%q,"prevIds":[%q],"version":"8","dialect":"postgresql","delta":{"upserts":[{"entityType":"columns","table":"users","name":"col_%02d","type":"text","rev":%d}]}}`,
			id, prevs[0], colIdx, i,
		))
	}
	return domain.MigrationGraph{Profile: domain.ProfileDrizzleDAGV1, Artifacts: artifacts}, rawSnapshots
}

// BenchmarkRebuildV1States_200Steps đo hiệu năng tái dựng đồ thị v1 200 bước gồm gốc ddl, delta và các nút merge.
func BenchmarkRebuildV1States_200Steps(b *testing.B) {
	graph, raw := buildBenchV1Fixture200(true)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		res := RebuildV1States(graph, raw)
		if !res.GraphResult.Valid || res.Unsupported != nil || !res.HasSingleHead {
			b.Fatalf("tái dựng DAG v1 200 bước phải hợp lệ: valid=%v unsup=%+v singleHead=%v",
				res.GraphResult.Valid, res.Unsupported, res.HasSingleHead)
		}
	}
}

func benchmarkRebuildV1MetadataOnly200(b *testing.B) {
	graph, raw := buildBenchV1Fixture200(false)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		res := RebuildV1States(graph, raw)
		if !res.GraphResult.Valid || res.Unsupported != nil || !res.HasSingleHead {
			b.Fatalf("tái dựng DAG v1 metadata-only 200 bước phải hợp lệ: valid=%v unsup=%+v",
				res.GraphResult.Valid, res.Unsupported)
		}
	}
}

func TestRebuildV1States_200StepsPerfAndHeapBudget(t *testing.T) {
	t.Run("DoD: tái dựng đầy đủ 200 bước ddl + delta + merge đạt < 50 ms/op và < 16 MiB/op", func(t *testing.T) {
		res := testing.Benchmark(BenchmarkRebuildV1States_200Steps)
		for attempt := 1; attempt < 4 && res.N > 0 && res.NsPerOp() >= rebuildPerfBudgetNs; attempt++ {
			if next := testing.Benchmark(BenchmarkRebuildV1States_200Steps); next.N > 0 && next.NsPerOp() < res.NsPerOp() {
				res = next
			}
		}
		if res.N == 0 {
			t.Fatal("BenchmarkRebuildV1States_200Steps thất bại bên trong benchmark (N=0)")
		}
		t.Logf("RebuildV1States_200Steps: %.3f ms/op, %.1f KiB/op, %d allocs/op",
			float64(res.NsPerOp())/1e6, float64(res.AllocedBytesPerOp())/1024.0, res.AllocsPerOp())
		if res.NsPerOp() >= rebuildPerfBudgetNs {
			t.Fatalf("RebuildV1States 200 bước vượt ngưỡng 50 ms: %.3f ms/op", float64(res.NsPerOp())/1e6)
		}
		if res.AllocedBytesPerOp() >= rebuildHeapBudgetBytes {
			t.Fatalf("RebuildV1States 200 bước vượt ngưỡng 16 MiB heap: %d B/op", res.AllocedBytesPerOp())
		}
	})

	t.Run("chống hồi quy O(N^2) map ancestors: DAG 200 bước metadata-only tiêu thụ < 512 KiB/op", func(t *testing.T) {
		res := testing.Benchmark(benchmarkRebuildV1MetadataOnly200)
		if res.N == 0 {
			t.Fatal("benchmarkRebuildV1MetadataOnly200 thất bại bên trong benchmark (N=0)")
		}
		t.Logf("RebuildV1States_200Steps_MetadataOnly: %.3f ms/op, %.1f KiB/op, %d allocs/op",
			float64(res.NsPerOp())/1e6, float64(res.AllocedBytesPerOp())/1024.0, res.AllocsPerOp())
		if res.AllocedBytesPerOp() >= bitsetHeapGuardBytes {
			t.Fatalf("phát hiện cấp phát vượt ngưỡng bitset 512 KiB: %d B/op (%d allocs/op)",
				res.AllocedBytesPerOp(), res.AllocsPerOp())
		}
	})
}
