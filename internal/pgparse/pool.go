package pgparse

import "sync"

// MaxConcurrentABI là trần số lượng instance WASM chạy đồng thời để giữ MemStats.Sys <= 350 MiB (R-01 / NFR-1).
const MaxConcurrentABI = 16

var (
	abiPoolMu sync.Mutex
	abiPool   []*wasmABI
	abiSlots  = make(chan struct{}, MaxConcurrentABI)
)

// PoolStats phản ánh trạng thái vận hành của pool ABI wazero tại thời điểm kiểm tra.
type PoolStats struct {
	Initialized   bool
	Pooled        int
	InUse         int
	MaxConcurrent int
}

// RuntimeStats trả về thống kê hiện tại của pool ABI wazero.
func RuntimeStats() PoolStats {
	abiPoolMu.Lock()
	pooled := len(abiPool)
	abiPoolMu.Unlock()
	return PoolStats{
		Initialized:   IsRuntimeInitialized(),
		Pooled:        pooled,
		InUse:         len(abiSlots),
		MaxConcurrent: MaxConcurrentABI,
	}
}

func acquireABI() (*wasmABI, error) {
	if err := initRuntime(); err != nil {
		return nil, err
	}
	abiSlots <- struct{}{}

	abiPoolMu.Lock()
	if n := len(abiPool); n > 0 {
		inst := abiPool[n-1]
		abiPool[n-1] = nil
		abiPool = abiPool[:n-1]
		abiPoolMu.Unlock()
		inst.slotHeld = true
		return inst, nil
	}
	abiPoolMu.Unlock()

	inst, err := newWASMABI()
	if err != nil {
		<-abiSlots
		return nil, err
	}
	inst.slotHeld = true
	return inst, nil
}

func (a *wasmABI) releaseSlot() {
	if a != nil && a.slotHeld {
		a.slotHeld = false
		<-abiSlots
	}
}

// Close trả ABI khỏe mạnh về pool và luôn giải phóng slot semaphore (kể cả khi tainted hoặc panic).
// Không gọi mod.Close() vì env.memory được chia sẻ chung giữa các instance đang chạy song song.
func (a *wasmABI) Close() {
	if r := recover(); r != nil {
		if a != nil {
			a.tainted = true
			a.releaseSlot()
		}
		panic(r)
	}
	if a == nil {
		return
	}
	held := a.slotHeld
	a.slotHeld = false
	if !a.tainted {
		abiPoolMu.Lock()
		if len(abiPool) < MaxConcurrentABI {
			abiPool = append(abiPool, a)
		}
		abiPoolMu.Unlock()
	}
	if held {
		<-abiSlots
	}
}

func tryAcquireABISlot() bool {
	select {
	case abiSlots <- struct{}{}:
		return true
	default:
		return false
	}
}
