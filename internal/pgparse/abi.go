package pgparse

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"

	pg_query "github.com/pganalyze/pg_query_go/v6"
	"google.golang.org/protobuf/proto"
)

const (
	protobufResultStructSize = 16
	pgQueryErrorStructSize   = 24
)

// RawParseError chứa siêu dữ liệu vị trí lỗi từ libpg_query; rawMessage không xuất ra ngoài để tuân thủ S1.
type RawParseError struct {
	Line       int
	Column     int
	CursorPos  int
	FuncName   string
	rawMessage string
}

// Error trả về thông điệp lỗi chỉ chứa tọa độ an toàn, tuyệt đối không in rawMessage hay literal SQL.
func (e *RawParseError) Error() string {
	if e == nil {
		return "sql parse error"
	}
	if e.Column > 0 {
		return fmt.Sprintf("sql parse error at line %d, column %d, cursor %d", e.Line, e.Column, e.CursorPos)
	}
	return fmt.Sprintf("sql parse error at line %d, cursor %d", e.Line, e.CursorPos)
}

// ParseProto phân tích chuỗi SQL PostgreSQL sang cây AST protobuf bằng libpg_query trên wazero.
func ParseProto(sqlText string) (*pg_query.ParseResult, error) {
	raw, err := runProtobufABI(sqlText, func(a *wasmABI) (*lazyFunc, *lazyFunc) {
		return &a.fPgQueryParseProtobuf, &a.fPgQueryFreeProtobufParseResult
	})
	if err != nil {
		return nil, err
	}
	tree := &pg_query.ParseResult{}
	if err := proto.Unmarshal(raw, tree); err != nil {
		return nil, fmt.Errorf("giải mã protobuf ParseResult thất bại: %w", err)
	}
	return tree, nil
}

// ScanProto tách chuỗi SQL thành danh sách token (bao gồm SQL_COMMENT) bằng bộ quét PostgreSQL thật.
func ScanProto(sqlText string) (*pg_query.ScanResult, error) {
	raw, err := runProtobufABI(sqlText, func(a *wasmABI) (*lazyFunc, *lazyFunc) {
		return &a.fPgQueryScan, &a.fPgQueryFreeScanResult
	})
	if err != nil {
		return nil, err
	}
	scanRes := &pg_query.ScanResult{}
	if err := proto.Unmarshal(raw, scanRes); err != nil {
		return nil, fmt.Errorf("giải mã protobuf ScanResult thất bại: %w", err)
	}
	return scanRes, nil
}

func runProtobufABI(sqlText string, pick func(*wasmABI) (*lazyFunc, *lazyFunc)) ([]byte, error) {
	if err := rejectEmbeddedNUL(sqlText); err != nil {
		return nil, err
	}
	a, err := acquireABI()
	if err != nil {
		return nil, err
	}
	defer a.Close()

	ctx := context.Background()
	inputC, err := a.allocCString(ctx, sqlText)
	if err != nil {
		return nil, err
	}
	defer inputC.free(ctx)

	callFn, freeFn := pick(a)
	raw, err := a.callProtobufResult(ctx, callFn, freeFn, inputC)
	if err != nil {
		return nil, remapRawParseError(err, sqlText, newLineIndex(sqlText), 0, len(sqlText))
	}
	return raw, nil
}

func rejectEmbeddedNUL(sqlText string) error {
	idx := strings.IndexByte(sqlText, 0)
	if idx < 0 {
		return nil
	}
	line, col := newLineIndex(sqlText).lineColAtByte(sqlText, idx)
	return &RawParseError{
		Line:       line,
		Column:     col,
		CursorPos:  utf8.RuneCountInString(sqlText[:idx]) + 1,
		FuncName:   "nul_byte_guard",
		rawMessage: "invalid byte sequence: embedded NUL byte",
	}
}

func (a *wasmABI) callProtobufResult(ctx context.Context, callFn, freeFn *lazyFunc, input cString) ([]byte, error) {
	resPtr, err := a.mallocUint32(ctx, protobufResultStructSize)
	if err != nil {
		return nil, err
	}
	defer a.safeFreePtr(ctx, &a.fFree, resPtr)

	if _, err := callFn.call2(ctx, uint64(resPtr), uint64(input.ptr)); err != nil {
		a.tainted = true
		return nil, err
	}
	defer a.safeFreePtr(ctx, freeFn, resPtr)

	return a.decodeProtobufResult(resPtr)
}

func (a *wasmABI) decodeProtobufResult(resPtr uint32) ([]byte, error) {
	resBuf, ok := a.mem.Read(resPtr, protobufResultStructSize)
	if !ok {
		a.tainted = true
		return nil, errWASMRead
	}
	if errPtr := binary.LittleEndian.Uint32(resBuf[12:16]); errPtr != 0 {
		return nil, a.readRawParseError(errPtr)
	}
	pbLen := binary.LittleEndian.Uint32(resBuf[0:4])
	pbPtr := binary.LittleEndian.Uint32(resBuf[4:8])
	if pbLen == 0 {
		return nil, nil
	}
	pbBuf, ok := a.mem.Read(pbPtr, pbLen)
	if !ok {
		a.tainted = true
		return nil, errWASMRead
	}
	return bytes.Clone(pbBuf), nil
}

func (a *wasmABI) readRawParseError(errPtr uint32) error {
	if errPtr > math.MaxUint32-pgQueryErrorStructSize {
		a.tainted = true
		return errWASMRead
	}
	rawMsg, err := readCStringPtr(a.mem, errPtr)
	if err != nil {
		a.tainted = true
		return err
	}
	funcName, err := readCStringPtr(a.mem, errPtr+4)
	if err != nil {
		a.tainted = true
		return err
	}
	lineRaw, okLine := a.mem.ReadUint32Le(errPtr + 12)
	cursorRaw, okCursor := a.mem.ReadUint32Le(errPtr + 16)
	if !okLine || !okCursor {
		a.tainted = true
		return errWASMRead
	}
	return &RawParseError{
		Line:       uint32ToNonNegInt(lineRaw),
		CursorPos:  uint32ToNonNegInt(cursorRaw),
		FuncName:   funcName,
		rawMessage: rawMsg,
	}
}
