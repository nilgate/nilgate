package pgparse

import (
	"context"
	"errors"
	"testing"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// tinyWasmOnePageMemory là mô-đun WASM hợp lệ tối giản chỉ xuất 1 trang bộ nhớ 64 KiB cho unit test.
var tinyWasmOnePageMemory = []byte{
	0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
	0x05, 0x03, 0x01, 0x00, 0x01,
	0x07, 0x0a, 0x01, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
}

func newTestWASMMemory(t *testing.T) api.Memory {
	t.Helper()
	ctx := context.Background()
	rt := wazero.NewRuntime(ctx)
	t.Cleanup(func() {
		if err := rt.Close(ctx); err != nil {
			t.Errorf("đóng runtime test thất bại: %v", err)
		}
	})
	mod, err := rt.Instantiate(ctx, tinyWasmOnePageMemory)
	if err != nil {
		t.Fatalf("khởi tạo bộ nhớ WASM test thất bại: %v", err)
	}
	return mod.Memory()
}

type fakeFunc struct {
	api.Function
	ret uint64
	err error
}

func (f *fakeFunc) Call(_ context.Context, _ ...uint64) ([]uint64, error) {
	if f.err != nil {
		return nil, f.err
	}
	return []uint64{f.ret}, nil
}

func (f *fakeFunc) CallWithStack(_ context.Context, stack []uint64) error {
	if f.err != nil {
		return f.err
	}
	if len(stack) > 0 {
		stack[0] = f.ret
	}
	return nil
}

type fakeModule struct {
	api.Module
	globals map[string]api.Global
	funcs   map[string]api.Function
}

func (m *fakeModule) ExportedGlobal(name string) api.Global     { return m.globals[name] }
func (m *fakeModule) ExportedFunction(name string) api.Function { return m.funcs[name] }

type fakeGlobal struct{ val uint64 }

func (g fakeGlobal) Type() api.ValueType { return api.ValueTypeI32 }
func (g fakeGlobal) Get() uint64         { return g.val }
func (g fakeGlobal) String() string      { return "fakeGlobal" }

func TestMemoryErrorBranches(t *testing.T) {
	t.Run("readCStringPtr, allocCString và safeFreePtr xử lý đúng lỗi biên", func(t *testing.T) {
		mem := newTestWASMMemory(t)
		memEnd := mem.Size()
		if s, err := readCStringPtr(mem, 0); err != nil || s != "" {
			t.Fatalf("con trỏ 0 phải trả chuỗi rỗng, nhận %q, %v", s, err)
		}
		if _, err := readCStringPtr(mem, memEnd-2); !errors.Is(err, errWASMRead) {
			t.Fatalf("kỳ vọng errWASMRead khi vượt biên đọc con trỏ, nhận %v", err)
		}
		tailPtr := memEnd - 8
		mem.WriteUint32Le(0, tailPtr)
		for i := tailPtr; i < memEnd; i++ {
			mem.WriteByte(i, 'A')
		}
		if _, err := readCStringPtr(mem, 0); !errors.Is(err, errWASMRead) {
			t.Fatalf("kỳ vọng errWASMRead cho chuỗi thiếu ký tự NUL, nhận %v", err)
		}

		ctx := context.Background()
		abiBadMalloc := &wasmABI{fMalloc: lazyFunc{fn: &fakeFunc{err: errors.New("oom")}}, mem: mem}
		if _, err := abiBadMalloc.allocCString(ctx, "SELECT 1"); err == nil || !abiBadMalloc.tainted {
			t.Fatal("allocCString gặp lỗi malloc phải trả lỗi và đánh dấu tainted")
		}
		abiBadWrite := &wasmABI{fMalloc: lazyFunc{fn: &fakeFunc{ret: uint64(memEnd - 4)}}, mem: mem}
		if _, err := abiBadWrite.allocCString(ctx, "SELECT 123456"); !errors.Is(err, errWASMWrite) || !abiBadWrite.tainted {
			t.Fatalf("allocCString ghi vượt biên phải trả errWASMWrite, nhận %v", err)
		}

		cString{}.free(ctx)
		freeErrABI := &wasmABI{fFree: lazyFunc{fn: &fakeFunc{err: errors.New("free trap")}}}
		freeErrABI.safeFreePtr(ctx, &freeErrABI.fFree, 8)
		if !freeErrABI.tainted {
			t.Fatal("safeFreePtr gặp lỗi phải đánh dấu tainted")
		}
		freeErrABI.safeFreePtr(ctx, &freeErrABI.fFree, 8)
	})
}

func TestLayoutErrorBranches(t *testing.T) {
	t.Run("lazyFunc, readRootThreadLayout và initInstanceTLSAndStack từ chối module thiếu symbol", func(t *testing.T) {
		ctx := context.Background()
		emptyMod := &fakeModule{}
		if _, err := (&lazyFunc{mod: emptyMod, name: "missing"}).call0(ctx); err == nil {
			t.Fatal("kỳ vọng lỗi khi thiếu hàm xuất khẩu WASM")
		}
		if _, _, err := readRootThreadLayout(emptyMod); err == nil {
			t.Fatal("kỳ vọng lỗi khi thiếu global TLS/stack")
		}
		badAlignMod := &fakeModule{globals: map[string]api.Global{
			"__tls_size": fakeGlobal{16}, "__tls_align": fakeGlobal{0}, "__stack_pointer": fakeGlobal{64},
		}}
		if _, _, err := readRootThreadLayout(badAlignMod); err == nil {
			t.Fatal("kỳ vọng lỗi khi __tls_align == 0")
		}
		if err := initInstanceTLSAndStack(ctx, emptyMod, 16, 8, 64); err == nil {
			t.Fatal("kỳ vọng lỗi khi thiếu __wasm_init_tls")
		}
		nonMutMod := &fakeModule{
			funcs:   map[string]api.Function{"__wasm_init_tls": &fakeFunc{}},
			globals: map[string]api.Global{"__stack_pointer": fakeGlobal{64}},
		}
		if err := initInstanceTLSAndStack(ctx, nonMutMod, 16, 8, 64); err == nil {
			t.Fatal("kỳ vọng lỗi khi __stack_pointer không phải MutableGlobal")
		}
	})
}
