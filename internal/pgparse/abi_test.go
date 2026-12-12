package pgparse

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

func TestRawParseErrorSafetyAndConversions(t *testing.T) {
	t.Run("RawParseError không in rawMessage và các hàm ép kiểu chặn tràn 32-bit", func(t *testing.T) {
		var nilErr *RawParseError
		if nilErr.Error() != "sql parse error" {
			t.Fatalf("thông điệp lỗi nil bất thường: %q", nilErr.Error())
		}
		rawErr := &RawParseError{Line: 7, CursorPos: 19, FuncName: "scanner_yyerror", rawMessage: "SECRET_CCCD_012345678901"}
		if strings.Contains(rawErr.Error(), "SECRET_CCCD") {
			t.Fatalf("RawParseError.Error() bị rò rawMessage: %q", rawErr.Error())
		}
		if _, err := uint64ToUint32(math.MaxUint32 + 1); !errors.Is(err, errWASMOverflow) {
			t.Fatalf("kỳ vọng errWASMOverflow cho uint64 vượt 32-bit, nhận %v", err)
		}
		if _, err := intToUint32(-1); !errors.Is(err, errWASMOverflow) {
			t.Fatalf("kỳ vọng errWASMOverflow cho int âm, nhận %v", err)
		}
		if got := uint32ToNonNegInt(math.MaxUint32); got != 0 {
			t.Fatalf("kỳ vọng 0 khi uint32 vượt MaxInt32, nhận %d", got)
		}
	})
}

func TestABIPoolDiscardOnTaintedOrPanic(t *testing.T) {
	t.Run("ABI hỏng hoặc gặp panic không bao giờ được trả lại vào abiPool", func(t *testing.T) {
		var nilABI *wasmABI
		nilABI.Close()

		abiPoolMu.Lock()
		before := len(abiPool)
		abiPoolMu.Unlock()

		tainted := &wasmABI{tainted: true}
		tainted.Close()

		panicking := &wasmABI{}
		func() {
			defer func() {
				if r := recover(); r == nil {
					t.Fatal("kỳ vọng panic được truyền tiếp sau khi đánh dấu tainted")
				}
			}()
			defer panicking.Close()
			panic("mô phỏng trap WASM")
		}()
		if !panicking.tainted {
			t.Fatal("ABI gặp panic phải được đánh dấu tainted=true")
		}

		abiPoolMu.Lock()
		after := len(abiPool)
		abiPoolMu.Unlock()
		if after != before {
			t.Fatalf("abiPool không được phép tăng khi loại bỏ ABI hỏng: trước=%d, sau=%d", before, after)
		}
	})
}

func TestRuntimeErrorPathsAndRootMemory(t *testing.T) {
	t.Run("createWASMRuntime dọn tài nguyên khi bytecode hỏng và allocRootMemory/freeRootMemory hoạt động sạch", func(t *testing.T) {
		if _, _, _, err := createWASMRuntime([]byte("invalid-wasm"), tinyWasmOnePageMemory); err == nil {
			t.Fatal("kỳ vọng lỗi biên dịch với bytecode WASM hỏng")
		}
		if _, _, _, err := createWASMRuntime(tinyWasmOnePageMemory, []byte("invalid-mem")); err == nil {
			t.Fatal("kỳ vọng lỗi khởi tạo env.memory với bytecode hỏng")
		}
		if err := initRuntime(); err != nil {
			t.Fatalf("initRuntime thất bại: %v", err)
		}
		ctx := context.Background()
		ptr, err := allocRootMemory(ctx, 32)
		if err != nil || ptr == 0 {
			t.Fatalf("allocRootMemory thất bại: ptr=%d, err=%v", ptr, err)
		}
		freeRootMemory(ctx, ptr)
	})
}

func TestDecodeAndCallErrorBranches(t *testing.T) {
	t.Run("decodeProtobufResult, readRawParseError và callProtobufResult đánh dấu tainted khi lỗi bộ nhớ/trap", func(t *testing.T) {
		mem := newTestWASMMemory(t)
		memEnd := mem.Size()
		abiBadRead := &wasmABI{mem: mem}
		if _, err := abiBadRead.decodeProtobufResult(memEnd - 8); !errors.Is(err, errWASMRead) || !abiBadRead.tainted {
			t.Fatalf("decodeProtobufResult đọc vượt biên phải trả errWASMRead, nhận %v", err)
		}
		abiBadErr := &wasmABI{mem: mem}
		if err := abiBadErr.readRawParseError(memEnd - 8); !errors.Is(err, errWASMRead) || !abiBadErr.tainted {
			t.Fatalf("readRawParseError đọc vượt biên phải trả errWASMRead, nhận %v", err)
		}
		abiWrapErr := &wasmABI{mem: mem}
		if err := abiWrapErr.readRawParseError(math.MaxUint32 - 10); !errors.Is(err, errWASMRead) || !abiWrapErr.tainted {
			t.Fatalf("readRawParseError gần MaxUint32 phải chống wrap-around, nhận %v", err)
		}
		if out, err := (&wasmABI{mem: mem}).decodeProtobufResult(0); err != nil || out != nil {
			t.Fatalf("kỳ vọng nil khi pbLen=0, nhận %v, %v", out, err)
		}
		mem.WriteUint32Le(0, 100)
		mem.WriteUint32Le(4, memEnd-8)
		abiPBRead := &wasmABI{mem: mem}
		if _, err := abiPBRead.decodeProtobufResult(0); !errors.Is(err, errWASMRead) || !abiPBRead.tainted {
			t.Fatalf("kỳ vọng errWASMRead khi đọc payload protobuf vượt biên, nhận %v", err)
		}

		badCallABI := &wasmABI{
			fMalloc: lazyFunc{fn: &fakeFunc{ret: 8}},
			fFree:   lazyFunc{fn: &fakeFunc{}},
			mem:     mem,
		}
		failFn := &lazyFunc{fn: &fakeFunc{err: errors.New("trap")}}
		if _, err := badCallABI.callProtobufResult(context.Background(), failFn, &badCallABI.fFree, cString{ptr: 4}); err == nil || !badCallABI.tainted {
			t.Fatal("callProtobufResult gặp trap phải trả lỗi và đánh dấu tainted")
		}
	})
}

func TestRejectEmbeddedNULBytes(t *testing.T) {
	t.Run("ParseProto và ScanProto từ chối fail-closed mọi chuỗi SQL chứa byte NUL nhúng (chống cắt cụt C-string)", func(t *testing.T) {
		bundle := synthetic.NewGenerator(42).BuildTrapBundle()
		cases := []struct {
			name       string
			sqlText    string
			wantLine   int
			wantCursor int
		}{
			{
				name:       "cắt cụt sau câu lệnh hợp lệ trên dòng 1",
				sqlText:    "SELECT 1;\x00DROP TABLE users;",
				wantLine:   1,
				wantCursor: 10,
			},
			{
				name:       "cắt cụt chứa bẫy PII ở dòng 2",
				sqlText:    "SELECT 1;\n-- ok\x00" + bundle.CCCD + " " + bundle.DSN,
				wantLine:   2,
				wantCursor: 16,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				for _, call := range []func(string) error{
					func(s string) error { _, err := ParseProto(s); return err },
					func(s string) error { _, err := ScanProto(s); return err },
				} {
					err := call(tc.sqlText)
					var rawErr *RawParseError
					if !errors.As(err, &rawErr) {
						t.Fatalf("kỳ vọng *RawParseError cho chuỗi chứa NUL, nhận %T (%v)", err, err)
					}
					if rawErr.Line != tc.wantLine || rawErr.CursorPos != tc.wantCursor || rawErr.FuncName != "nul_byte_guard" {
						t.Fatalf("siêu dữ liệu lỗi NUL không khớp: %+v", rawErr)
					}
					if strings.Contains(err.Error(), bundle.CCCD) || strings.Contains(err.Error(), bundle.DSN) {
						t.Fatalf("lỗi NUL rò rỉ dữ liệu bẫy PII: %q", err.Error())
					}
				}
			})
		}
	})
}
