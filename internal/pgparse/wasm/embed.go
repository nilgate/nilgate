// Package wasm nhúng bytecode WebAssembly của libpg_query (PostgreSQL 17.7) kèm mã băm khóa chuỗi cung ứng.
package wasm

import _ "embed"

const (
	// LibPGQuerySHA256 là mã băm SHA-256 gốc của libpg_query.so từ wasilibs/go-pgquery.
	LibPGQuerySHA256 = "8cdc5236e2f89d1daef3728297ecf028cd68ef6fe2c6a4bfebf8094588b8c83b"

	// MemorySHA256 là mã băm SHA-256 gốc của memory.wasm từ wasilibs/go-pgquery.
	MemorySHA256 = "e8742208966f8e41c9e692ce44cec83574a4c314f7f1d31b504ed5ce8dafc542"
)

// LibPGQuery chứa bytecode WASM của thư viện libpg_query (PostgreSQL 17.7).
//
//go:embed libpg_query.so
var LibPGQuery []byte

// Memory chứa mô-đun bộ nhớ dùng chung env.memory cho wazero.
//
//go:embed memory.wasm
var Memory []byte
