package pgparse

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

const (
	ceilingBurstWorkers = 32
	budgetWorkers       = 16
	budgetIterations    = 20
	memoryWarnBudgetB   = uint64(350 << 20)
	bytesPerMiB         = 1024.0 * 1024.0
)

var benchmarkDrizzleMigration = strings.Join([]string{
	"-- Migration tổng hợp Drizzle 5 câu lệnh DDL (tiếng Việt UTF-8)",
	"CREATE TABLE users (id serial PRIMARY KEY, email text NOT NULL, created_at timestamptz DEFAULT now());",
	"--> statement-breakpoint",
	"CREATE TABLE orders (id serial PRIMARY KEY, user_id int4 NOT NULL, total_cents int8 NOT NULL);",
	"--> statement-breakpoint",
	"CREATE INDEX idx_orders_user_id ON orders (user_id);",
	"--> statement-breakpoint",
	"ALTER TABLE orders ADD CONSTRAINT fk_orders_user FOREIGN KEY (user_id) REFERENCES users (id);",
	"--> statement-breakpoint",
	"ALTER TABLE users ADD COLUMN status text NOT NULL DEFAULT 'active';",
}, "\n")

func TestABIPoolConcurrencyCeiling(t *testing.T) {
	t.Run("32 goroutine gọi ParseSQL đồng thời bị chặn tối đa 16 ABI và trả đủ slot về 0 sau khi xong", func(t *testing.T) {
		startGate := make(chan struct{})
		errCh := make(chan error, ceilingBurstWorkers)
		var wg sync.WaitGroup
		for i := range ceilingBurstWorkers {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				<-startGate
				out, err := ParseSQL(benchmarkDrizzleMigration)
				if err != nil || out.PGVersion != expectedPGVersion || len(out.Statements) != 5 {
					errCh <- fmt.Errorf("worker %d: ParseSQL thất bại: out=%+v err=%v", id, out, err)
				}
			}(i)
		}
		close(startGate)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}

		stats := RuntimeStats()
		if stats.MaxConcurrent != MaxConcurrentABI {
			t.Fatalf("MaxConcurrent không khớp: nhận %d, kỳ vọng %d", stats.MaxConcurrent, MaxConcurrentABI)
		}
		if stats.Pooled > MaxConcurrentABI {
			t.Fatalf("kích thước abiPool vượt trần %d: nhận %d", MaxConcurrentABI, stats.Pooled)
		}
		if stats.InUse != 0 {
			t.Fatalf("rò rỉ slot semaphore sau khi 32 goroutine kết thúc: InUse=%d", stats.InUse)
		}
	})
}

func TestABISlotReleaseOnTaintedOrPanic(t *testing.T) {
	t.Run("Close giải phóng slot semaphore cả khi ABI tainted lẫn khi xảy ra panic", func(t *testing.T) {
		if RuntimeStats().MaxConcurrent != MaxConcurrentABI {
			t.Fatalf("MaxConcurrent chưa được cấu hình về %d", MaxConcurrentABI)
		}
		acquireSlotForTest(t)
		tainted := &wasmABI{tainted: true, slotHeld: true}
		tainted.Close()
		if got := RuntimeStats().InUse; got != 0 {
			t.Fatalf("Close trên ABI tainted phải giải phóng slot, nhận InUse=%d", got)
		}

		acquireSlotForTest(t)
		panicking := &wasmABI{slotHeld: true}
		func() {
			defer func() {
				if r := recover(); r == nil {
					t.Fatal("kỳ vọng panic được truyền tiếp sau khi giải phóng slot")
				}
			}()
			defer panicking.Close()
			panic("mô phỏng trap giải phóng slot")
		}()
		if got := RuntimeStats().InUse; got != 0 {
			t.Fatalf("Close khi gặp panic phải giải phóng slot, nhận InUse=%d", got)
		}
	})
}

func acquireSlotForTest(t *testing.T) {
	t.Helper()
	if !tryAcquireABISlot() {
		t.Fatal("không thể chiếm slot ABI cho bài kiểm thử giải phóng slot")
	}
}

func TestConcurrentParseSQLAndMemoryBudget(t *testing.T) {
	t.Run("TC-057/R-01: 16 goroutine gọi ParseSQL+ScanComments+SanitizeParseError đồng thời đạt 0 race và MemStats.Sys <= 350 MiB", func(t *testing.T) {
		bundle := synthetic.NewGenerator(42).BuildTrapBundle()
		var peakSys, peakHeapAlloc, peakHeapSys atomic.Uint64
		recordMem := func() {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			updateAtomicMax(&peakSys, ms.Sys)
			updateAtomicMax(&peakHeapAlloc, ms.HeapAlloc)
			updateAtomicMax(&peakHeapSys, ms.HeapSys)
		}
		recordMem()

		stopSampler := make(chan struct{})
		samplerDone := make(chan struct{})
		go func() {
			defer close(samplerDone)
			ticker := time.NewTicker(5 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-stopSampler:
					return
				case <-ticker.C:
					recordMem()
				}
			}
		}()

		errCh := make(chan error, budgetWorkers)
		startGate := make(chan struct{})
		var wg sync.WaitGroup
		for i := range budgetWorkers {
			wg.Add(1)
			go runMemoryBudgetWorker(&wg, startGate, i, bundle, errCh)
		}
		close(startGate)
		wg.Wait()
		close(stopSampler)
		<-samplerDone
		recordMem()
		close(errCh)

		for err := range errCh {
			t.Fatal(err)
		}
		pSys := peakSys.Load()
		t.Logf("đỉnh bộ nhớ 16 goroutine: Sys=%.2f MiB, HeapAlloc=%.2f MiB, HeapSys=%.2f MiB, stats=%+v",
			float64(pSys)/bytesPerMiB, float64(peakHeapAlloc.Load())/bytesPerMiB, float64(peakHeapSys.Load())/bytesPerMiB, RuntimeStats())
		if pSys > memoryWarnBudgetB {
			t.Fatalf("đỉnh MemStats.Sys vượt ngân sách R-01 (350 MiB): %.2f MiB", float64(pSys)/bytesPerMiB)
		}
		stats := RuntimeStats()
		if stats.InUse != 0 || stats.Pooled > MaxConcurrentABI {
			t.Fatalf("trạng thái pool sau burst bất thường: %+v", stats)
		}
	})
}

func runMemoryBudgetWorker(wg *sync.WaitGroup, startGate <-chan struct{}, id int, bundle synthetic.TrapBundle, errCh chan<- error) {
	defer wg.Done()
	<-startGate
	for range budgetIterations {
		out, err := ParseSQL(benchmarkDrizzleMigration)
		if err != nil || out.PGVersion != expectedPGVersion || out.BreakpointCount != 4 || len(out.Statements) != 5 {
			errCh <- fmt.Errorf("worker %d: ParseSQL hợp lệ sai kết quả: out=%+v err=%v", id, out, err)
			return
		}
		comments, err := ScanComments([]byte(benchmarkDrizzleMigration))
		if err != nil || len(comments) < 5 {
			errCh <- fmt.Errorf("worker %d: ScanComments sai kết quả: len=%d err=%v", id, len(comments), err)
			return
		}
		_, parseErr := ParseSQL(bundle.BrokenSQLWithPII)
		diag := SanitizeParseError("drizzle/0001_bad.sql", parseErr)
		if diag == nil || diag.ExitCode != exitcode.Incomplete || diag.RuleID != RuleIDParseError || strings.Contains(diag.Error(), bundle.CCCD) {
			errCh <- fmt.Errorf("worker %d: SanitizeParseError không hợp lệ: %+v", id, diag)
			return
		}
	}
}

func updateAtomicMax(target *atomic.Uint64, candidate uint64) {
	for {
		cur := target.Load()
		if candidate <= cur || target.CompareAndSwap(cur, candidate) {
			return
		}
	}
}

func BenchmarkParseSQLWarmSerial(b *testing.B) {
	if _, err := ParseSQL(benchmarkDrizzleMigration); err != nil {
		b.Fatalf("khởi động warm ParseSQL thất bại: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		out, err := ParseSQL(benchmarkDrizzleMigration)
		if err != nil || len(out.Statements) != 5 {
			b.Fatalf("ParseSQL benchmark thất bại: err=%v", err)
		}
	}
}

func BenchmarkParseSQLConcurrent16(b *testing.B) {
	if _, err := ParseSQL(benchmarkDrizzleMigration); err != nil {
		b.Fatalf("khởi động warm ParseSQL thất bại: %v", err)
	}
	procs := max(1, runtime.GOMAXPROCS(0))
	b.SetParallelism((budgetWorkers + procs - 1) / procs)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			out, err := ParseSQL(benchmarkDrizzleMigration)
			if err != nil || len(out.Statements) != 5 {
				b.Errorf("ParseSQL đồng thời thất bại: err=%v", err)
				return
			}
		}
	})
}
