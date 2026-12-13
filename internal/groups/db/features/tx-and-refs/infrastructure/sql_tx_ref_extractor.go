package infrastructure

import (
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/domain"
	"github.com/nilgate/nilgate/internal/pgparse"
	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// ExtractSQLTxAndRefs phân tích tệp SQL bằng pgparse WASM sang đầu vào cho EvaluateTxSafety và EvaluateStaleReferences.
func ExtractSQLTxAndRefs(filePath, sqlText string) (application.ExtractedSQLFile, *application.SQLParseFailure) {
	out := application.ExtractedSQLFile{Path: filePath}
	parsed, err := pgparse.ParseSQL(sqlText)
	if err != nil {
		return out, toSQLParseFailure(filePath, err)
	}
	bpOffsets := findBreakpointOffsets(sqlText)
	batchIdxList, batchCounts := assignStatementBatches(parsed.Statements, bpOffsets)

	for i, ps := range parsed.Statements {
		batchIdx := batchIdxList[i]
		extractParsedStmt(filePath, ps, batchIdx, batchCounts[batchIdx], &out)
	}
	return out, nil
}

func extractParsedStmt(file string, ps pgparse.ParsedStatement, batchIdx, batchCnt int, out *application.ExtractedSQLFile) {
	if ps.Stmt == nil {
		return
	}
	base := domain.TxStatementInput{
		Kind: domain.TxStmtOther, File: file, Line: ps.Line, Column: ps.Column,
		BatchIndex: batchIdx, BatchStmtCount: batchCnt,
	}
	switch n := ps.Stmt.Node.(type) {
	case *pg_query.Node_TransactionStmt:
		base.Kind = mapTransactionStmtKind(n.TransactionStmt)
		out.TxStmts = append(out.TxStmts, base)
	case *pg_query.Node_CreateStmt:
		extractCreateStmt(n.CreateStmt, base, out)
	case *pg_query.Node_IndexStmt:
		extractIndexStmt(n.IndexStmt, base, out)
	case *pg_query.Node_DropStmt:
		extractDropStmt(n.DropStmt, base, out)
	case *pg_query.Node_ReindexStmt:
		extractReindexStmt(n.ReindexStmt, base, out)
	case *pg_query.Node_AlterEnumStmt:
		extractAlterEnumStmt(n.AlterEnumStmt, base, out)
	case *pg_query.Node_AlterTableStmt:
		extractAlterTableStmt(n.AlterTableStmt, base, out)
	case *pg_query.Node_RenameStmt:
		extractRenameStmt(n.RenameStmt, base, out)
	default:
		base.ReferencedTokens = collectHashedStringLiterals(ps.Stmt)
		out.TxStmts = append(out.TxStmts, base)
	}
}

func mapTransactionStmtKind(ts *pg_query.TransactionStmt) domain.TxStmtKind {
	switch ts.GetKind() {
	case pg_query.TransactionStmtKind_TRANS_STMT_BEGIN, pg_query.TransactionStmtKind_TRANS_STMT_START:
		return domain.TxStmtBegin
	case pg_query.TransactionStmtKind_TRANS_STMT_COMMIT, pg_query.TransactionStmtKind_TRANS_STMT_COMMIT_PREPARED:
		return domain.TxStmtCommit
	case pg_query.TransactionStmtKind_TRANS_STMT_ROLLBACK, pg_query.TransactionStmtKind_TRANS_STMT_ROLLBACK_PREPARED:
		return domain.TxStmtRollback
	case pg_query.TransactionStmtKind_TRANS_STMT_SAVEPOINT, pg_query.TransactionStmtKind_TRANS_STMT_RELEASE, pg_query.TransactionStmtKind_TRANS_STMT_ROLLBACK_TO:
		return domain.TxStmtSavepoint
	default:
		return domain.TxStmtOther
	}
}

func extractCreateStmt(cs *pg_query.CreateStmt, base domain.TxStatementInput, out *application.ExtractedSQLFile) {
	rel := cs.GetRelation()
	schema, table := normPGSchema(rel.GetSchemaname()), rel.GetRelname()
	if table != "" {
		out.DDLOps = append(out.DDLOps, domain.DestructiveDDLOp{
			Kind: domain.OpCreateTable, File: base.File, Line: base.Line, Column: base.Column,
			Schema: schema, Table: table,
		})
	}
	if cs.GetPartspec() != nil && table != "" {
		base.Kind, base.Schema, base.Table = domain.TxStmtCreatePartitionedTable, schema, table
		out.PartitionedTables = append(out.PartitionedTables, schema+"."+strings.ToLower(table))
	} else {
		base.ReferencedTokens = collectHashedStringLiterals(&pg_query.Node{Node: &pg_query.Node_CreateStmt{CreateStmt: cs}})
	}
	out.TxStmts = append(out.TxStmts, base)
}

func extractIndexStmt(is *pg_query.IndexStmt, base domain.TxStatementInput, out *application.ExtractedSQLFile) {
	rel := is.GetRelation()
	schema, table := normPGSchema(rel.GetSchemaname()), rel.GetRelname()
	var cols []string
	for _, p := range is.GetIndexParams() {
		if elem := p.GetIndexElem(); elem != nil && elem.GetName() != "" {
			cols = append(cols, elem.GetName())
		}
	}
	if is.GetConcurrent() {
		base.Kind = domain.TxStmtCreateIndexConcurrently
		base.Schema, base.Table, base.ObjectName = schema, table, is.GetIdxname()
		base.Columns, base.IsUnique = cols, is.GetUnique()
	}
	base.ReferencedTokens = collectHashedStringLiterals(&pg_query.Node{Node: &pg_query.Node_IndexStmt{IndexStmt: is}})
	out.TxStmts = append(out.TxStmts, base)
}

func extractDropStmt(ds *pg_query.DropStmt, base domain.TxStatementInput, out *application.ExtractedSQLFile) {
	switch ds.GetRemoveType() {
	case pg_query.ObjectType_OBJECT_INDEX:
		if ds.GetConcurrent() {
			for _, obj := range ds.GetObjects() {
				s, name := extractPGObjectName(obj)
				st := base
				st.Kind, st.Schema, st.ObjectName = domain.TxStmtDropIndexConcurrently, s, name
				out.TxStmts = append(out.TxStmts, st)
			}
			return
		}
	case pg_query.ObjectType_OBJECT_TABLE:
		for _, obj := range ds.GetObjects() {
			s, name := extractPGObjectName(obj)
			if name != "" {
				out.DDLOps = append(out.DDLOps, domain.DestructiveDDLOp{
					Kind: domain.OpDropTable, File: base.File, Line: base.Line, Column: base.Column,
					Schema: s, Table: name,
				})
				out.DroppedTables = append(out.DroppedTables, s+"."+strings.ToLower(name))
			}
		}
	}
	out.TxStmts = append(out.TxStmts, base)
}

func extractReindexStmt(rs *pg_query.ReindexStmt, base domain.TxStatementInput, out *application.ExtractedSQLFile) {
	concurrent := false
	for _, p := range rs.GetParams() {
		if de := p.GetDefElem(); de != nil && strings.EqualFold(de.GetDefname(), "concurrently") {
			concurrent = true
			if arg := de.GetArg(); arg != nil {
				if bv := arg.GetBoolean(); bv != nil {
					concurrent = bv.GetBoolval()
				}
			}
		}
	}
	if concurrent {
		base.Kind = domain.TxStmtReindexConcurrently
		if rel := rs.GetRelation(); rel != nil {
			base.Schema, base.ObjectName = normPGSchema(rel.GetSchemaname()), rel.GetRelname()
		} else {
			base.ObjectName = rs.GetName()
		}
	}
	out.TxStmts = append(out.TxStmts, base)
}

func extractAlterEnumStmt(ae *pg_query.AlterEnumStmt, base domain.TxStatementInput, out *application.ExtractedSQLFile) {
	if ae.GetNewVal() != "" {
		schema, name := extractPGNameList(ae.GetTypeName())
		base.Kind, base.Schema, base.ObjectName = domain.TxStmtAlterTypeAddValue, schema, name
		base.EnumValueToken = hashEnumToken(ae.GetNewVal())
	}
	out.TxStmts = append(out.TxStmts, base)
}

func extractAlterTableStmt(at *pg_query.AlterTableStmt, base domain.TxStatementInput, out *application.ExtractedSQLFile) {
	rel := at.GetRelation()
	schema, table := normPGSchema(rel.GetSchemaname()), rel.GetRelname()
	for _, c := range at.GetCmds() {
		cmd := c.GetAlterTableCmd()
		if cmd == nil {
			continue
		}
		switch cmd.GetSubtype() {
		case pg_query.AlterTableType_AT_AddColumn:
			if cd := cmd.GetDef().GetColumnDef(); cd != nil && cd.GetColname() != "" {
				out.DDLOps = append(out.DDLOps, domain.DestructiveDDLOp{
					Kind: domain.OpAddColumn, File: base.File, Line: base.Line, Column: base.Column,
					Schema: schema, Table: table, ColName: cd.GetColname(),
				})
			}
		case pg_query.AlterTableType_AT_DropColumn:
			if cmd.GetName() != "" {
				out.DDLOps = append(out.DDLOps, domain.DestructiveDDLOp{
					Kind: domain.OpDropColumn, File: base.File, Line: base.Line, Column: base.Column,
					Schema: schema, Table: table, ColName: cmd.GetName(),
				})
			}
		}
	}
	base.ReferencedTokens = collectHashedStringLiterals(&pg_query.Node{Node: &pg_query.Node_AlterTableStmt{AlterTableStmt: at}})
	out.TxStmts = append(out.TxStmts, base)
}

func extractRenameStmt(rs *pg_query.RenameStmt, base domain.TxStatementInput, out *application.ExtractedSQLFile) {
	rel := rs.GetRelation()
	schema, table := normPGSchema(rel.GetSchemaname()), rel.GetRelname()
	switch rs.GetRenameType() {
	case pg_query.ObjectType_OBJECT_TABLE:
		if table != "" && rs.GetNewname() != "" {
			out.DDLOps = append(out.DDLOps, domain.DestructiveDDLOp{
				Kind: domain.OpRenameTable, File: base.File, Line: base.Line, Column: base.Column,
				Schema: schema, Table: table, NewTable: rs.GetNewname(),
			})
		}
	case pg_query.ObjectType_OBJECT_COLUMN:
		if table != "" && rs.GetSubname() != "" && rs.GetNewname() != "" {
			out.DDLOps = append(out.DDLOps, domain.DestructiveDDLOp{
				Kind: domain.OpRenameColumn, File: base.File, Line: base.Line, Column: base.Column,
				Schema: schema, Table: table, ColName: rs.GetSubname(), NewColName: rs.GetNewname(),
			})
		}
	}
	out.TxStmts = append(out.TxStmts, base)
}
