package infrastructure

import (
	"cmp"
	"slices"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
	"github.com/nilgate/nilgate/internal/pgparse"
	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// SQLSourceFile đại diện một tệp SQL nguồn cần chuyển AST sang danh sách lệnh miền.
type SQLSourceFile struct {
	Path    string
	Content string
}

// SQLToDomainResult gom chuỗi lệnh đã trích từ AST hoặc chẩn đoán lỗi cú pháp đã làm sạch (0% literal SQL).
type SQLToDomainResult struct {
	Inputs    []domain.ClassifiedStatementInput
	ParseDiag *pgparse.ParseDiagnostic
}

// ConvertSQLToDomainInputs phân tích một tệp SQL qua libpg_query WASM và chuyển AST sang lệnh miền.
func ConvertSQLToDomainInputs(file SQLSourceFile) SQLToDomainResult {
	parsed, err := pgparse.ParseSQL(file.Content)
	if err != nil {
		return SQLToDomainResult{ParseDiag: pgparse.SanitizeParseError(file.Path, err)}
	}
	inputs := make([]domain.ClassifiedStatementInput, 0, len(parsed.Statements))
	for _, st := range parsed.Statements {
		inputs = append(inputs, mapParsedNode(file.Path, st.Line, st.Stmt)...)
	}
	return SQLToDomainResult{Inputs: normalizePartitionChildIndexes(inputs)}
}

// MergeSQLAndOutOfBandInputs chuyển đổi và ghép nối các tệp SQL chính cùng tệp tách giao dịch outOfBandDir.
func MergeSQLAndOutOfBandInputs(mainFiles, outOfBandFiles []SQLSourceFile) SQLToDomainResult {
	oobSorted := slices.Clone(outOfBandFiles)
	slices.SortFunc(oobSorted, func(a, b SQLSourceFile) int {
		return cmp.Compare(a.Path, b.Path)
	})

	allFiles := make([]SQLSourceFile, 0, len(mainFiles)+len(oobSorted))
	allFiles = append(allFiles, mainFiles...)
	allFiles = append(allFiles, oobSorted...)

	merged := make([]domain.ClassifiedStatementInput, 0)
	for _, f := range allFiles {
		res := ConvertSQLToDomainInputs(f)
		if res.ParseDiag != nil {
			return SQLToDomainResult{ParseDiag: res.ParseDiag}
		}
		merged = append(merged, res.Inputs...)
	}
	return SQLToDomainResult{Inputs: normalizePartitionChildIndexes(merged)}
}

func normalizePartitionChildIndexes(inputs []domain.ClassifiedStatementInput) []domain.ClassifiedStatementInput {
	childTables := make(map[string]bool)
	attachedChildIdxs := make(map[string]bool)
	for _, in := range inputs {
		if in.SubKind == "" {
			continue
		}
		switch in.RawTag {
		case "CreatePartitionChildStmt":
			childTables[in.SubKind] = true
		case "AlterIndexAttachPartitionStmt":
			attachedChildIdxs[in.SubKind] = true
		}
	}
	if len(childTables) == 0 && len(attachedChildIdxs) == 0 {
		return inputs
	}
	out := slices.Clone(inputs)
	for i, in := range out {
		idx, ok := in.Stmt.(domain.CreateIndexStmt)
		if !ok {
			continue
		}
		tblKey := domain.CanonicalTableKey(idx.Schema, idx.Table)
		idxKey := domain.CanonicalTableKey(idx.Schema, idx.Name)
		if childTables[tblKey] || attachedChildIdxs[idxKey] {
			out[i] = domain.ClassifiedStatementInput{File: in.File, Line: in.Line, RawTag: "PartitionChildIndexStmt"}
		}
	}
	return out
}

func mapParsedNode(file string, line int, node *pg_query.Node) []domain.ClassifiedStatementInput {
	if node == nil {
		return nil
	}
	if mapped, handled := mapModelNode(file, line, node); handled {
		return mapped
	}
	if tag, sub, handled := mapNonModelTag(node); handled {
		return []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: tag, SubKind: sub}}
	}
	return []domain.ClassifiedStatementInput{{File: file, Line: line, RawTag: "UnknownStmt"}}
}

func mapModelNode(file string, line int, node *pg_query.Node) ([]domain.ClassifiedStatementInput, bool) {
	switch n := node.Node.(type) {
	case *pg_query.Node_CreateStmt:
		return mapCreateStmt(file, line, n.CreateStmt), true
	case *pg_query.Node_AlterTableStmt:
		return mapAlterTableStmt(file, line, n.AlterTableStmt), true
	case *pg_query.Node_RenameStmt:
		return mapRenameStmt(file, line, n.RenameStmt), true
	case *pg_query.Node_AlterObjectSchemaStmt:
		return mapAlterObjectSchemaStmt(file, line, n.AlterObjectSchemaStmt), true
	case *pg_query.Node_IndexStmt:
		return mapIndexStmt(file, line, n.IndexStmt), true
	case *pg_query.Node_DropStmt:
		return mapDropStmt(file, line, n.DropStmt), true
	case *pg_query.Node_CreateEnumStmt:
		return mapCreateEnumStmt(file, line, n.CreateEnumStmt), true
	case *pg_query.Node_AlterEnumStmt:
		return mapAlterEnumStmt(file, line, n.AlterEnumStmt), true
	case *pg_query.Node_DoStmt:
		return tryMapStaticDrizzleDoBlock(file, line, n.DoStmt)
	default:
		return nil, false
	}
}

func mapNonModelTag(node *pg_query.Node) (string, string, bool) {
	switch n := node.Node.(type) {
	case *pg_query.Node_TransactionStmt:
		return "TransactionStmt", "", true
	case *pg_query.Node_VariableSetStmt:
		k := n.VariableSetStmt.GetKind()
		if k == pg_query.VariableSetKind_VAR_RESET || k == pg_query.VariableSetKind_VAR_RESET_ALL {
			return "VariableResetStmt", "", true
		}
		return "VariableSetStmt", "", true
	case *pg_query.Node_VariableShowStmt:
		return "VariableShowStmt", "", true
	case *pg_query.Node_CreateSchemaStmt:
		return "CreateSchemaStmt", "", true
	case *pg_query.Node_SelectStmt:
		if n.SelectStmt.GetIntoClause() != nil {
			return "SelectStmt", "select_into", true
		}
		return "SelectStmt", "", true
	case *pg_query.Node_CreateTableAsStmt:
		if n.CreateTableAsStmt.GetObjtype() == pg_query.ObjectType_OBJECT_MATVIEW {
			return "CreateMatViewStmt", "", true
		}
		return "CreateTableAsStmt", "", true
	case *pg_query.Node_DoStmt:
		return "DoStmt", "", true
	case *pg_query.Node_CallStmt:
		return "CallStmt", "", true
	default:
		return mapOutOfModelNodeTag(node)
	}
}

func mapOutOfModelNodeTag(node *pg_query.Node) (string, string, bool) {
	switch n := node.Node.(type) {
	case *pg_query.Node_CreateTrigStmt:
		return "CreateTrigStmt", "", true
	case *pg_query.Node_CreateFunctionStmt:
		if n.CreateFunctionStmt.GetIsProcedure() {
			return "CreateProcedureStmt", "", true
		}
		return "CreateFunctionStmt", "", true
	case *pg_query.Node_InsertStmt:
		return "InsertStmt", "", true
	case *pg_query.Node_UpdateStmt:
		return "UpdateStmt", "", true
	case *pg_query.Node_DeleteStmt:
		return "DeleteStmt", "", true
	case *pg_query.Node_TruncateStmt:
		return "TruncateStmt", "", true
	case *pg_query.Node_MergeStmt:
		return "MergeStmt", "", true
	case *pg_query.Node_CommentStmt:
		return "CommentStmt", "", true
	case *pg_query.Node_CreateExtensionStmt:
		return "CreateExtensionStmt", "", true
	case *pg_query.Node_CreateSeqStmt:
		return "CreateSeqStmt", "", true
	case *pg_query.Node_AlterSeqStmt:
		return "AlterSeqStmt", "", true
	case *pg_query.Node_ViewStmt:
		return "ViewStmt", "", true
	case *pg_query.Node_RefreshMatViewStmt:
		return "RefreshMatViewStmt", "", true
	case *pg_query.Node_GrantStmt:
		return "GrantStmt", "", true
	case *pg_query.Node_GrantRoleStmt:
		return "GrantRoleStmt", "", true
	case *pg_query.Node_CreatePolicyStmt:
		return "CreatePolicyStmt", "", true
	case *pg_query.Node_AlterPolicyStmt:
		return "AlterPolicyStmt", "", true
	case *pg_query.Node_CreateDomainStmt:
		return "CreateDomainStmt", "", true
	default:
		return "", "", false
	}
}
