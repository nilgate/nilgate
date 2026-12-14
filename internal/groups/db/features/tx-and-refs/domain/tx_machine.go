package domain

import (
	"slices"
	"strings"
)

// TxMachineConfig cấu hình ngữ cảnh giao dịch đầu vào cho máy trạng thái tx-and-refs.
type TxMachineConfig struct {
	RunnerWrapsInTx        bool
	IsOutOfBandFile        bool
	KnownPartitionedTables map[string]bool
}

// TxStmtKind phân loại câu lệnh SQL có tác động đến giao dịch hoặc quy tắc CONCURRENTLY/ENUM.
type TxStmtKind string

const (
	TxStmtBegin                   TxStmtKind = "begin"
	TxStmtCommit                  TxStmtKind = "commit"
	TxStmtRollback                TxStmtKind = "rollback"
	TxStmtSavepoint               TxStmtKind = "savepoint"
	TxStmtCreatePartitionedTable  TxStmtKind = "create_partitioned_table"
	TxStmtCreateIndexConcurrently TxStmtKind = "create_index_concurrently"
	TxStmtDropIndexConcurrently   TxStmtKind = "drop_index_concurrently"
	TxStmtReindexConcurrently     TxStmtKind = "reindex_concurrently"
	TxStmtAlterTypeAddValue       TxStmtKind = "alter_type_add_value"
	TxStmtOther                   TxStmtKind = "other"
)

// TxStatementInput mô tả một câu lệnh đã trích xuất cấu trúc từ AST cho máy trạng thái giao dịch.
type TxStatementInput struct {
	Kind             TxStmtKind
	File             string
	Line             int
	Column           int
	BatchIndex       int
	BatchStmtCount   int
	Schema           string
	Table            string
	ObjectName       string
	Columns          []string
	IsUnique         bool
	EnumValueToken   string
	ReferencedTokens []string
}

// TxViolationKind mã phân loại vi phạm an toàn giao dịch NG-DB-DRZ-002.
type TxViolationKind string

const (
	TxViolationCreateIndexConcurrently TxViolationKind = "create_index_concurrently"
	TxViolationDropIndexConcurrently   TxViolationKind = "drop_index_concurrently"
	TxViolationReindexConcurrently     TxViolationKind = "reindex_concurrently"
	TxViolationUnsafeAddEnumValue      TxViolationKind = "unsafe_add_enum_value"
	TxViolationPartitionedConcurrently TxViolationKind = "partitioned_concurrently"
)

// TxViolation chứa metadata cấu trúc của một vi phạm giao dịch (tuyệt đối không chứa hằng SQL theo BR-012).
type TxViolation struct {
	Kind                TxViolationKind
	File                string
	Line                int
	Column              int
	Schema              string
	Table               string
	ObjectName          string
	Columns             []string
	IsUnique            bool
	IsPartitionedTarget bool
	InTransaction       bool
	InExplicitTx        bool
	InMultiStmtBatch    bool
}

// RunnerTxClosedNote ghi nhận vị trí kịch bản tự đóng giao dịch bọc ngoài của trình chạy.
type RunnerTxClosedNote struct {
	File string
	Line int
}

// TxEvalResult tổng hợp các vi phạm và ghi chú trạng thái giao dịch sau khi duyệt luồng câu lệnh.
type TxEvalResult struct {
	Violations             []TxViolation
	RunnerTxClosedByScript bool
	RunnerTxClosedNotes    []RunnerTxClosedNote
	EndedInTransaction     bool
}

type pendingEnumEntry struct {
	schema     string
	enumName   string
	batchOnly  bool
	batchIndex int
}

type txMachineState struct {
	inTx         bool
	explicitOpen bool
	partitioned  map[string]bool
	pendingEnums map[string]pendingEnumEntry
	result       TxEvalResult
}

// EvaluateTxSafety chạy máy trạng thái giao dịch câu lệnh phát hiện lỗi NG-DB-DRZ-002.
func EvaluateTxSafety(cfg TxMachineConfig, stmts []TxStatementInput) TxEvalResult {
	st := &txMachineState{
		inTx:         cfg.RunnerWrapsInTx && !cfg.IsOutOfBandFile,
		partitioned:  normalizePartitionedSet(cfg.KnownPartitionedTables),
		pendingEnums: make(map[string]pendingEnumEntry),
	}
	for _, stmt := range stmts {
		st.step(stmt)
	}
	st.result.EndedInTransaction = st.inTx
	return st.result
}

func (st *txMachineState) step(stmt TxStatementInput) {
	st.purgeExpiredBatchEnums(stmt.BatchIndex)
	if stmt.Kind != TxStmtBegin && stmt.Kind != TxStmtCommit && stmt.Kind != TxStmtRollback &&
		stmt.Kind != TxStmtSavepoint && stmt.Kind != TxStmtAlterTypeAddValue {
		st.checkPendingEnumRefs(stmt)
	}
	switch stmt.Kind {
	case TxStmtBegin:
		st.inTx, st.explicitOpen = true, true
	case TxStmtCommit, TxStmtRollback:
		if st.inTx && !st.explicitOpen {
			st.result.RunnerTxClosedByScript = true
			st.result.RunnerTxClosedNotes = append(st.result.RunnerTxClosedNotes, RunnerTxClosedNote{File: stmt.File, Line: stmt.Line})
		}
		st.inTx, st.explicitOpen = false, false
		clear(st.pendingEnums)
	case TxStmtSavepoint:
		// SAVEPOINT / RELEASE / ROLLBACK TO giữ nguyên giao dịch cha đang mở.
	case TxStmtCreatePartitionedTable:
		if key := canonicalTxTableKey(stmt.Schema, stmt.Table); key != "" {
			st.partitioned[key] = true
		}
	case TxStmtCreateIndexConcurrently:
		st.evalConcurrently(stmt, TxViolationCreateIndexConcurrently, st.partitioned[canonicalTxTableKey(stmt.Schema, stmt.Table)])
	case TxStmtDropIndexConcurrently:
		st.evalConcurrently(stmt, TxViolationDropIndexConcurrently, false)
	case TxStmtReindexConcurrently:
		st.evalConcurrently(stmt, TxViolationReindexConcurrently, false)
	case TxStmtAlterTypeAddValue:
		if (st.inTx || stmt.BatchStmtCount > 1) && stmt.EnumValueToken != "" {
			st.pendingEnums[stmt.EnumValueToken] = pendingEnumEntry{
				schema: normalizeTxSchema(stmt.Schema), enumName: cleanTxIdent(stmt.ObjectName),
				batchOnly: !st.inTx, batchIndex: stmt.BatchIndex,
			}
		}
	}
}

func (st *txMachineState) evalConcurrently(stmt TxStatementInput, kind TxViolationKind, isPart bool) {
	multiBatch := stmt.BatchStmtCount > 1
	if !isPart && !st.inTx && !multiBatch {
		return
	}
	if isPart {
		kind = TxViolationPartitionedConcurrently
	}
	st.result.Violations = append(st.result.Violations, TxViolation{
		Kind: kind, File: stmt.File, Line: stmt.Line, Column: stmt.Column,
		Schema: normalizeTxSchema(stmt.Schema), Table: cleanTxIdent(stmt.Table),
		ObjectName: cleanTxIdent(stmt.ObjectName), Columns: slices.Clone(stmt.Columns),
		IsUnique: stmt.IsUnique, IsPartitionedTarget: isPart,
		InTransaction: st.inTx, InExplicitTx: st.explicitOpen, InMultiStmtBatch: multiBatch,
	})
}

func (st *txMachineState) checkPendingEnumRefs(stmt TxStatementInput) {
	if len(st.pendingEnums) == 0 || len(stmt.ReferencedTokens) == 0 {
		return
	}
	seen := make(map[string]bool)
	multiBatch := stmt.BatchStmtCount > 1
	for _, tok := range stmt.ReferencedTokens {
		entry, ok := st.pendingEnums[tok]
		if !ok || (entry.batchOnly && (!multiBatch || entry.batchIndex != stmt.BatchIndex)) {
			continue
		}
		dedupKey := entry.schema + "." + entry.enumName
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true
		st.result.Violations = append(st.result.Violations, TxViolation{
			Kind: TxViolationUnsafeAddEnumValue, File: stmt.File, Line: stmt.Line, Column: stmt.Column,
			Schema: entry.schema, ObjectName: entry.enumName,
			InTransaction: st.inTx, InExplicitTx: st.explicitOpen, InMultiStmtBatch: multiBatch,
		})
	}
}

func (st *txMachineState) purgeExpiredBatchEnums(batchIdx int) {
	if st.inTx {
		return
	}
	for tok, entry := range st.pendingEnums {
		if entry.batchOnly && entry.batchIndex != batchIdx {
			delete(st.pendingEnums, tok)
		}
	}
}

func normalizePartitionedSet(raw map[string]bool) map[string]bool {
	out := make(map[string]bool, len(raw))
	for k, ok := range raw {
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(k)
		var key string
		if dot := strings.IndexByte(trimmed, '.'); dot >= 0 {
			key = canonicalTxTableKey(trimmed[:dot], trimmed[dot+1:])
		} else {
			key = canonicalTxTableKey("public", trimmed)
		}
		if key != "" {
			out[key] = true
		}
	}
	return out
}

func canonicalTxTableKey(schema, table string) string {
	t := cleanTxIdent(table)
	if t == "" {
		return ""
	}
	return normalizeTxSchema(schema) + "." + t
}

func normalizeTxSchema(schema string) string {
	if s := cleanTxIdent(schema); s != "" {
		return s
	}
	return "public"
}

func cleanTxIdent(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = strings.ReplaceAll(s[1:len(s)-1], `""`, `"`)
	}
	return strings.ToLower(strings.TrimSpace(s))
}
