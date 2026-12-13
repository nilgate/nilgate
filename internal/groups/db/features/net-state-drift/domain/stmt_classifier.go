package domain

import "strings"

// StatementClass phân loại mỗi câu lệnh SQL vào 3 tập rời nhau M / O / U (SPEC-008 / BR-001 / BR-023).
type StatementClass string

const (
	ClassModel          StatementClass = "M"
	ClassOutOfModel     StatementClass = "O"
	ClassUnknownDynamic StatementClass = "U"
)

// CoverageGapCategoryOutOfModel khớp khóa category trong evidence-report.schema.json.
const CoverageGapCategoryOutOfModel = "outOfModel"

// ClassifiedStatementInput mang câu lệnh đã trích từ AST để tầng miền phân lớp M / O / U (0% raw SQL).
type ClassifiedStatementInput struct {
	File    string
	Line    int
	Stmt    DDLStatement
	RawTag  string
	SubKind string
}

// DomainCoverageGap ghi nhận câu lệnh thuộc Lớp O (ngoài miền chiếu M nhưng không tự sửa ẩn lược đồ M).
type DomainCoverageGap struct {
	Category  string
	File      string
	Line      int
	Construct string
}

// DynamicStatementDiagnostic ghi nhận câu lệnh thuộc Lớp U buộc chuyển trạng thái INCOMPLETE (mã 3).
type DynamicStatementDiagnostic struct {
	File      string
	Line      int
	Construct string
}

// ClassificationResult là kết quả phân lớp rời nhau cho một câu lệnh đơn lẻ.
type ClassificationResult struct {
	Class        StatementClass
	ApplyStmt    DDLStatement
	CoverageGap  *DomainCoverageGap
	DynamicIssue *DynamicStatementDiagnostic
}

// EvaluateStatementsResult tổng hợp trạng thái lược đồ cuối cùng, CoverageGap (Lớp O) và lỗi động (Lớp U).
type EvaluateStatementsResult struct {
	FinalState    *SchemaModel
	CoverageGaps  []DomainCoverageGap
	DynamicIssues []DynamicStatementDiagnostic
	Incomplete    bool
}

// ClassifyStatement phân lớp một câu lệnh vào đúng một trong 3 tập rời nhau M / O / U.
func ClassifyStatement(in ClassifiedStatementInput) ClassificationResult {
	if in.Stmt != nil {
		return ClassificationResult{Class: ClassModel, ApplyStmt: in.Stmt}
	}
	tag := strings.TrimSpace(in.RawTag)
	sub := strings.ToLower(strings.TrimSpace(in.SubKind))

	if isNeutralModelTag(tag, sub) {
		return ClassificationResult{Class: ClassModel}
	}
	if construct, ok := classifyOutOfModelConstruct(tag, sub); ok {
		return ClassificationResult{
			Class: ClassOutOfModel,
			CoverageGap: &DomainCoverageGap{
				Category:  CoverageGapCategoryOutOfModel,
				File:      in.File,
				Line:      in.Line,
				Construct: construct,
			},
		}
	}
	return ClassificationResult{
		Class: ClassUnknownDynamic,
		DynamicIssue: &DynamicStatementDiagnostic{
			File:      in.File,
			Line:      in.Line,
			Construct: classifyDynamicConstruct(tag, sub),
		},
	}
}

// EvaluateClassifiedStatements phân lớp toàn chuỗi câu lệnh và áp dụng tuần tự Lớp M khi không có Lớp U.
func EvaluateClassifiedStatements(initial *SchemaModel, inputs []ClassifiedStatementInput) (EvaluateStatementsResult, error) {
	gaps := make([]DomainCoverageGap, 0)
	dynIssues := make([]DynamicStatementDiagnostic, 0)
	applyQueue := make([]DDLStatement, 0, len(inputs))

	for _, in := range inputs {
		classified := ClassifyStatement(in)
		switch classified.Class {
		case ClassModel:
			if classified.ApplyStmt != nil {
				applyQueue = append(applyQueue, classified.ApplyStmt)
			}
		case ClassOutOfModel:
			if classified.CoverageGap != nil {
				gaps = append(gaps, *classified.CoverageGap)
			}
		case ClassUnknownDynamic:
			if classified.DynamicIssue != nil {
				dynIssues = append(dynIssues, *classified.DynamicIssue)
			}
		}
	}

	if len(dynIssues) > 0 {
		return EvaluateStatementsResult{
			FinalState:    nil,
			CoverageGaps:  gaps,
			DynamicIssues: dynIssues,
			Incomplete:    true,
		}, nil
	}

	finalState, err := ApplyStatements(initial, applyQueue)
	if err != nil {
		return EvaluateStatementsResult{}, err
	}
	return EvaluateStatementsResult{
		FinalState:    finalState,
		CoverageGaps:  gaps,
		DynamicIssues: dynIssues,
		Incomplete:    false,
	}, nil
}

func isNeutralModelTag(tag, sub string) bool {
	switch tag {
	case "TransactionStmt", "VariableSetStmt", "VariableResetStmt", "VariableShowStmt",
		"CreateSchemaStmt", "AlterTableValidateConstraintStmt",
		"AlterIndexAttachPartitionStmt", "PartitionChildIndexStmt":
		return true
	case "SelectStmt":
		return sub != "select_into"
	default:
		return false
	}
}

func classifyOutOfModelConstruct(tag, sub string) (string, bool) {
	switch tag {
	case "CreateTrigStmt", "DropTrigStmt":
		return "trigger", true
	case "CreateFunctionStmt", "CreateProcedureStmt", "DropFunctionStmt":
		return "function", true
	case "InsertStmt", "UpdateStmt", "DeleteStmt", "TruncateStmt", "MergeStmt":
		return "dml_backfill", true
	case "CommentStmt":
		return "comment", true
	case "CreateExtensionStmt", "DropExtensionStmt":
		return "extension", true
	case "CreateSeqStmt", "AlterSeqStmt", "DropSeqStmt":
		return "sequence", true
	case "ViewStmt", "CreateMatViewStmt", "RefreshMatViewStmt":
		return "view", true
	case "GrantStmt", "GrantRoleStmt":
		return "grant", true
	case "CreatePolicyStmt", "AlterPolicyStmt", "AlterTableRLSStmt":
		return "rls_policy", true
	case "AlterTableCheckConstraintStmt":
		return "check_constraint", true
	case "CreateDomainStmt":
		return "domain_type", true
	case "CreatePartitionChildStmt":
		return "partition_child_table", true
	case "DropStmt":
		return classifyOutOfModelDropSubKind(sub)
	default:
		return "", false
	}
}

func classifyOutOfModelDropSubKind(sub string) (string, bool) {
	switch sub {
	case "trigger":
		return "trigger", true
	case "function", "procedure":
		return "function", true
	case "extension":
		return "extension", true
	case "sequence":
		return "sequence", true
	case "view", "matview":
		return "view", true
	case "policy":
		return "rls_policy", true
	case "domain":
		return "domain_type", true
	default:
		return "", false
	}
}

func classifyDynamicConstruct(tag, sub string) string {
	switch tag {
	case "DoStmt":
		return "do_block"
	case "CallStmt":
		return "call_procedure"
	case "CreateTableAsStmt":
		return "create_table_as"
	case "SelectStmt":
		if sub == "select_into" {
			return "create_table_as"
		}
		return "unsupported_statement"
	case "CreateTableLikeStmt", "CreateTableInheritsStmt":
		return "create_table_derived"
	case "AlterTableUnsupportedAction":
		return "unsupported_alter_table"
	default:
		return "unsupported_statement"
	}
}
