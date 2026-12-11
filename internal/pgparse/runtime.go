// Package pgparse bọc bộ phân tích cú pháp PostgreSQL 17.7 (libpg_query) trên wazero không CGO.
package pgparse

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"sync/atomic"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/experimental"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/wasilibs/wazero-helpers/allocator"

	"github.com/nilgate/nilgate/internal/pgparse/wasm"
)

var (
	// wasmStdoutSink và wasmStderrSink luôn khóa cứng về io.Discard để cô lập 100% đầu ra WASM (ADR-001 §4 S2).
	wasmStdoutSink io.Writer = io.Discard
	wasmStderrSink io.Writer = io.Discard

	runtimeOnce        sync.Once
	runtimeInitialized atomic.Bool
	runtimeInitErr     error

	wasmRuntime  wazero.Runtime
	wasmCompiled wazero.CompiledModule
	rootMod      api.Module

	rootMu    sync.Mutex
	abiPoolMu sync.Mutex
	abiPool   []*wasmABI
)

// IsRuntimeInitialized báo runtime wazero đã được khởi tạo lười thành công hay chưa.
func IsRuntimeInitialized() bool {
	return runtimeInitialized.Load()
}

// newIsolatedModuleConfig tạo cấu hình module wazero gắn io.Discard cho cả Stdout lẫn Stderr.
func newIsolatedModuleConfig(startFuncs ...string) wazero.ModuleConfig {
	return wazero.NewModuleConfig().
		WithSysNanotime().
		WithStdout(wasmStdoutSink).
		WithStderr(wasmStderrSink).
		WithName("").
		WithStartFunctions(startFuncs...)
}

func initRuntime() error {
	runtimeOnce.Do(func() {
		rt, code, root, err := createWASMRuntime(wasm.LibPGQuery, wasm.Memory)
		if err != nil {
			runtimeInitErr = err
			return
		}
		wasmRuntime = rt
		wasmCompiled = code
		rootMod = root
		runtimeInitialized.Store(true)
	})
	return runtimeInitErr
}

func createWASMRuntime(libBytes, memBytes []byte) (wazero.Runtime, wazero.CompiledModule, api.Module, error) {
	ctx := experimental.WithMemoryAllocator(context.Background(), allocator.NewNonMoving())
	rtCfg := wazero.NewRuntimeConfig().WithCoreFeatures(
		api.CoreFeaturesV2 | experimental.CoreFeaturesThreads | experimental.CoreFeaturesExceptionHandling,
	)
	rt := wazero.NewRuntimeWithConfig(ctx, rtCfg)

	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		return nil, nil, nil, joinCloseError(ctx, rt, fmt.Errorf("khởi tạo WASI thất bại: %w", err))
	}
	code, err := rt.CompileModule(ctx, libBytes)
	if err != nil {
		return nil, nil, nil, joinCloseError(ctx, rt, fmt.Errorf("biên dịch module libpg_query WASM thất bại: %w", err))
	}
	if _, err := rt.InstantiateWithConfig(ctx, memBytes, wazero.NewModuleConfig().WithName("env")); err != nil {
		return nil, nil, nil, joinCloseError(ctx, rt, fmt.Errorf("khởi tạo bộ nhớ env WASM thất bại: %w", err))
	}
	root, err := rt.InstantiateModule(ctx, code, newIsolatedModuleConfig("_initialize"))
	if err != nil {
		return nil, nil, nil, joinCloseError(ctx, rt, fmt.Errorf("khởi tạo module gốc libpg_query thất bại: %w", err))
	}
	return rt, code, root, nil
}

func joinCloseError(ctx context.Context, rt wazero.Runtime, cause error) error {
	if closeErr := rt.Close(ctx); closeErr != nil {
		return errors.Join(cause, closeErr)
	}
	return cause
}

func acquireABI() (*wasmABI, error) {
	if err := initRuntime(); err != nil {
		return nil, err
	}
	abiPoolMu.Lock()
	if n := len(abiPool); n > 0 {
		inst := abiPool[n-1]
		abiPool[n-1] = nil
		abiPool = abiPool[:n-1]
		abiPoolMu.Unlock()
		return inst, nil
	}
	abiPoolMu.Unlock()
	return newWASMABI()
}

func newWASMABI() (*wasmABI, error) {
	ctx := context.Background()
	tlsAlign, totalSize, err := readRootThreadLayout(rootMod)
	if err != nil {
		return nil, err
	}
	ptr, err := allocRootMemory(ctx, totalSize)
	if err != nil {
		return nil, err
	}
	mod, err := wasmRuntime.InstantiateModule(ctx, wasmCompiled, newIsolatedModuleConfig())
	if err != nil {
		freeRootMemory(ctx, ptr)
		return nil, fmt.Errorf("khởi tạo instance libpg_query mới thất bại: %w", err)
	}
	if err := initInstanceTLSAndStack(ctx, mod, ptr, tlsAlign, totalSize); err != nil {
		freeRootMemory(ctx, ptr)
		return nil, err
	}
	inst := buildWASMABI(mod)
	if _, err := inst.fPgQueryInit.call0(ctx); err != nil {
		inst.tainted = true
		return nil, fmt.Errorf("gọi pg_query_init thất bại: %w", err)
	}
	return inst, nil
}

func readRootThreadLayout(mod api.Module) (uint64, uint64, error) {
	gTLSSize := mod.ExportedGlobal("__tls_size")
	gTLSAlign := mod.ExportedGlobal("__tls_align")
	gStackPtr := mod.ExportedGlobal("__stack_pointer")
	if gTLSSize == nil || gTLSAlign == nil || gStackPtr == nil {
		return 0, 0, errors.New("thiếu biến toàn cục TLS/stack trong module gốc WASM")
	}
	tlsSize, tlsAlign, stackSize := gTLSSize.Get(), gTLSAlign.Get(), gStackPtr.Get()
	totalSize := tlsSize + tlsAlign + stackSize
	if tlsAlign == 0 || tlsSize > math.MaxUint32 || tlsAlign > math.MaxUint32 || stackSize > math.MaxUint32 || totalSize > math.MaxUint32 {
		return 0, 0, errors.New("kích thước TLS/stack WASM không hợp lệ")
	}
	return tlsAlign, totalSize, nil
}

func allocRootMemory(ctx context.Context, size uint64) (uint32, error) {
	mallocFn := rootMod.ExportedFunction("malloc")
	if mallocFn == nil {
		return 0, errors.New("thiếu hàm malloc trong module gốc WASM")
	}
	rootMu.Lock()
	res, err := mallocFn.Call(ctx, size)
	rootMu.Unlock()
	if err != nil {
		return 0, fmt.Errorf("cấp phát vùng TLS/stack trên module gốc thất bại: %w", err)
	}
	if len(res) == 0 || res[0] == 0 {
		return 0, errors.New("malloc module gốc trả con trỏ rỗng")
	}
	return uint64ToUint32(res[0])
}

func freeRootMemory(ctx context.Context, ptr uint32) {
	freeFn := rootMod.ExportedFunction("free")
	if freeFn == nil || ptr == 0 {
		return
	}
	rootMu.Lock()
	_, _ = freeFn.Call(ctx, uint64(ptr))
	rootMu.Unlock()
}

func initInstanceTLSAndStack(ctx context.Context, mod api.Module, ptr uint32, tlsAlign, totalSize uint64) error {
	initTLS := mod.ExportedFunction("__wasm_init_tls")
	if initTLS == nil {
		return errors.New("thiếu hàm __wasm_init_tls trong instance WASM")
	}
	tlsBase := (uint64(ptr) + tlsAlign - 1) &^ (tlsAlign - 1)
	if _, err := initTLS.Call(ctx, tlsBase); err != nil {
		return fmt.Errorf("khởi tạo TLS WASM thất bại: %w", err)
	}
	stackGlobal, ok := mod.ExportedGlobal("__stack_pointer").(api.MutableGlobal)
	if !ok {
		return errors.New("biến __stack_pointer không phải MutableGlobal")
	}
	stackGlobal.Set((uint64(ptr) + totalSize) &^ 15)
	return nil
}

func buildWASMABI(mod api.Module) *wasmABI {
	return &wasmABI{
		fPgQueryInit:                    newLazyFunc(mod, "pg_query_init"),
		fPgQueryParseProtobuf:           newLazyFunc(mod, "pg_query_parse_protobuf"),
		fPgQueryFreeProtobufParseResult: newLazyFunc(mod, "pg_query_free_protobuf_parse_result"),
		fPgQueryScan:                    newLazyFunc(mod, "pg_query_scan"),
		fPgQueryFreeScanResult:          newLazyFunc(mod, "pg_query_free_scan_result"),
		fMalloc:                         newLazyFunc(mod, "malloc"),
		fFree:                           newLazyFunc(mod, "free"),
		mem:                             mod.Memory(),
		mod:                             mod,
	}
}

// Close trả ABI khỏe mạnh về pool; nếu có panic/trap hoặc bị đánh dấu hỏng thì loại bỏ khỏi pool.
// Không gọi mod.Close() vì env.memory được chia sẻ chung giữa các instance đang chạy song song.
func (a *wasmABI) Close() {
	if r := recover(); r != nil {
		if a != nil {
			a.tainted = true
		}
		panic(r)
	}
	if a == nil || a.tainted {
		return
	}
	abiPoolMu.Lock()
	abiPool = append(abiPool, a)
	abiPoolMu.Unlock()
}
