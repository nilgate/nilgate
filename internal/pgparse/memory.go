package pgparse

import (
	"context"
	"errors"
	"fmt"
	"math"

	"github.com/tetratelabs/wazero/api"
)

const maxCStringReadBytes = 1 << 20

var (
	errWASMWrite    = errors.New("ghi bộ nhớ WASM thất bại")
	errWASMRead     = errors.New("đọc bộ nhớ WASM thất bại")
	errWASMOverflow = errors.New("giá trị vượt giới hạn địa chỉ 32-bit của WASM")
)

type wasmABI struct {
	fPgQueryInit                    lazyFunc
	fPgQueryParseProtobuf           lazyFunc
	fPgQueryFreeProtobufParseResult lazyFunc
	fPgQueryScan                    lazyFunc
	fPgQueryFreeScanResult          lazyFunc
	fMalloc                         lazyFunc
	fFree                           lazyFunc
	mem                             api.Memory
	mod                             api.Module
	tainted                         bool
	slotHeld                        bool
}

type lazyFunc struct {
	fn   api.Function
	name string
	mod  api.Module
}

func newLazyFunc(mod api.Module, name string) lazyFunc {
	return lazyFunc{mod: mod, name: name}
}

func (f *lazyFunc) call0(ctx context.Context) (uint64, error) {
	var stack [1]uint64
	return f.callWithStack(ctx, stack[:])
}

func (f *lazyFunc) call1(ctx context.Context, arg1 uint64) (uint64, error) {
	var stack [1]uint64
	stack[0] = arg1
	return f.callWithStack(ctx, stack[:])
}

func (f *lazyFunc) call2(ctx context.Context, arg1, arg2 uint64) (uint64, error) {
	var stack [2]uint64
	stack[0] = arg1
	stack[1] = arg2
	return f.callWithStack(ctx, stack[:])
}

func (f *lazyFunc) callWithStack(ctx context.Context, stack []uint64) (uint64, error) {
	if f.fn == nil {
		f.fn = f.mod.ExportedFunction(f.name)
		if f.fn == nil {
			return 0, fmt.Errorf("không tìm thấy hàm WASM %s", f.name)
		}
	}
	if err := f.fn.CallWithStack(ctx, stack); err != nil {
		return 0, err
	}
	return stack[0], nil
}

type cString struct {
	ptr uint32
	abi *wasmABI
}

func (a *wasmABI) mallocUint32(ctx context.Context, size uint64) (uint32, error) {
	ptr64, err := a.fMalloc.call1(ctx, size)
	if err != nil {
		a.tainted = true
		return 0, err
	}
	ptr, err := uint64ToUint32(ptr64)
	if err != nil || ptr == 0 {
		a.tainted = true
		return 0, errWASMOverflow
	}
	return ptr, nil
}

func (a *wasmABI) safeFreePtr(ctx context.Context, freeFn *lazyFunc, ptr uint32) {
	if a.tainted || ptr == 0 {
		return
	}
	if _, err := freeFn.call1(ctx, uint64(ptr)); err != nil {
		a.tainted = true
	}
}

func (a *wasmABI) allocCString(ctx context.Context, s string) (cString, error) {
	size, err := intToUint32(len(s))
	if err != nil || size == math.MaxUint32 {
		return cString{}, errWASMOverflow
	}
	ptr, err := a.mallocUint32(ctx, uint64(size)+1)
	if err != nil {
		return cString{}, err
	}
	if ptr > math.MaxUint32-size {
		a.tainted = true
		return cString{}, errWASMOverflow
	}
	if !a.mem.WriteString(ptr, s) || !a.mem.WriteByte(ptr+size, 0) {
		a.tainted = true
		return cString{}, errWASMWrite
	}
	return cString{ptr: ptr, abi: a}, nil
}

func (s cString) free(ctx context.Context) {
	if s.abi == nil {
		return
	}
	s.abi.safeFreePtr(ctx, &s.abi.fFree, s.ptr)
}

func readCStringPtr(mem api.Memory, ptrAddr uint32) (string, error) {
	ptr, ok := mem.ReadUint32Le(ptrAddr)
	if !ok {
		return "", errWASMRead
	}
	if ptr == 0 {
		return "", nil
	}
	endPtr := ptr
	for endPtr-ptr < maxCStringReadBytes {
		b, ok := mem.ReadByte(endPtr)
		if !ok {
			return "", errWASMRead
		}
		if b == 0 {
			buf, ok := mem.Read(ptr, endPtr-ptr)
			if !ok {
				return "", errWASMRead
			}
			return string(buf), nil
		}
		if endPtr == math.MaxUint32 {
			return "", errWASMRead
		}
		endPtr++
	}
	return "", errWASMRead
}

func uint64ToUint32(v uint64) (uint32, error) {
	if v > math.MaxUint32 {
		return 0, errWASMOverflow
	}
	return uint32(v), nil
}

func intToUint32(v int) (uint32, error) {
	if v < 0 || uint64(v) > math.MaxUint32 {
		return 0, errWASMOverflow
	}
	return uint32(v), nil
}

func uint32ToNonNegInt(v uint32) int {
	if v > math.MaxInt32 {
		return 0
	}
	return int(v)
}
