package domain

type colTrack struct {
	origCol, curCol string
	createdInBatch  bool
	dropped         bool
	file            string
	line, col       int
}

type tableTrack struct {
	schema, origTable, curTable string
	createdInBatch              bool
	dropped                     bool
	file                        string
	line, col                   int
	colsByCur                   map[string]*colTrack
	allCols                     []*colTrack
}

// ResolveNetDestructiveChanges tính các thay đổi DROP/RENAME ròng sau khi khử nhiễu trong cùng đợt migration.
func ResolveNetDestructiveChanges(ops []DestructiveDDLOp) []NetDestructiveChange {
	byCur := make(map[string]*tableTrack)
	var all []*tableTrack
	getOrCreate := func(schema, table string) *tableTrack {
		key := schema + "." + table
		if tr, ok := byCur[key]; ok {
			return tr
		}
		tr := &tableTrack{schema: schema, origTable: table, curTable: table, colsByCur: make(map[string]*colTrack)}
		byCur[key] = tr
		all = append(all, tr)
		return tr
	}
	for _, op := range ops {
		applyDestructiveOp(op, byCur, &all, getOrCreate)
	}
	changes := collectNetChanges(all)
	sortNetChanges(changes)
	return changes
}

// EvaluateStaleReferences đối soát 3 nguồn tham chiếu tĩnh, lọc dynamicQueryRef và sinh cảnh báo 2 pha.
func EvaluateStaleReferences(in StaleRefEvalInput) StaleRefEvalResult {
	netChanges := ResolveNetDestructiveChanges(in.DDLChanges)
	res := StaleRefEvalResult{NetChanges: netChanges}
	if len(netChanges) == 0 {
		return res
	}
	snapTables := normalizeSnapshotTables(in.LatestSnapshot)
	hasViolation := make(map[string]bool)
	for _, c := range netChanges {
		before := len(res.Violations)
		res.Violations = append(res.Violations, matchSnapshotStaleRefs(c, snapTables)...)
		res.Violations = append(res.Violations, matchSchemaObjectStaleRefs(c, in.RemainingSchemaRefs)...)
		res.Violations = append(res.Violations, matchTSStaticStaleRefs(c, in.TSStaticReferences)...)
		if len(res.Violations) > before {
			hasViolation[netChangeKey(c)] = true
		}
	}
	sortStaleViolations(res.Violations)
	res.DynamicRefGaps = matchDynamicQueryGaps(netChanges, in.TSDynamicQueryRefs)
	for _, c := range netChanges {
		if !hasViolation[netChangeKey(c)] {
			res.RollingDeployAdvisories = append(res.RollingDeployAdvisories, RollingDeployAdvisory{
				ChangeKind: c.Kind, File: c.File, Line: c.Line, Column: c.Column,
				Schema: c.Schema, OldTable: c.OldTable, NewTable: c.NewTable,
				OldColumn: c.OldColumn, NewColumn: c.NewColumn,
			})
		}
	}
	return res
}

func applyDestructiveOp(op DestructiveDDLOp, byCur map[string]*tableTrack, all *[]*tableTrack, getOrCreate func(string, string) *tableTrack) {
	schema, tbl := normalizeTxSchema(op.Schema), cleanTxIdent(op.Table)
	if tbl == "" {
		return
	}
	switch op.Kind {
	case OpCreateTable:
		for _, prev := range *all {
			if prev.schema == schema && prev.curTable == tbl && prev.dropped {
				prev.dropped = false
			}
		}
		tr := &tableTrack{schema: schema, origTable: tbl, curTable: tbl, createdInBatch: true, colsByCur: make(map[string]*colTrack)}
		byCur[schema+"."+tbl] = tr
		*all = append(*all, tr)
	case OpDropTable:
		tr := getOrCreate(schema, tbl)
		tr.dropped, tr.file, tr.line, tr.col = true, op.File, op.Line, op.Column
		delete(byCur, schema+"."+tbl)
	case OpRenameTable:
		newTbl := cleanTxIdent(op.NewTable)
		if newTbl == "" || newTbl == tbl {
			return
		}
		tr := getOrCreate(schema, tbl)
		delete(byCur, schema+"."+tbl)
		tr.curTable, tr.file, tr.line, tr.col = newTbl, op.File, op.Line, op.Column
		byCur[schema+"."+newTbl] = tr
	case OpAddColumn, OpDropColumn, OpRenameColumn:
		applyColumnOp(getOrCreate(schema, tbl), op)
	}
}

func applyColumnOp(tr *tableTrack, op DestructiveDDLOp) {
	col := cleanTxIdent(op.ColName)
	if col == "" {
		return
	}
	switch op.Kind {
	case OpAddColumn:
		for _, prev := range tr.allCols {
			if prev.curCol == col && prev.dropped {
				prev.dropped = false
			}
		}
		ct := &colTrack{origCol: col, curCol: col, createdInBatch: true}
		tr.colsByCur[col] = ct
		tr.allCols = append(tr.allCols, ct)
	case OpDropColumn:
		ct := getOrCreateCol(tr, col)
		ct.dropped, ct.file, ct.line, ct.col = true, op.File, op.Line, op.Column
		delete(tr.colsByCur, col)
	case OpRenameColumn:
		newCol := cleanTxIdent(op.NewColName)
		if newCol == "" || newCol == col {
			return
		}
		ct := getOrCreateCol(tr, col)
		delete(tr.colsByCur, col)
		ct.curCol, ct.file, ct.line, ct.col = newCol, op.File, op.Line, op.Column
		tr.colsByCur[newCol] = ct
	}
}

func getOrCreateCol(tr *tableTrack, col string) *colTrack {
	if ct, ok := tr.colsByCur[col]; ok {
		return ct
	}
	ct := &colTrack{origCol: col, curCol: col}
	tr.colsByCur[col] = ct
	tr.allCols = append(tr.allCols, ct)
	return ct
}

func collectNetChanges(all []*tableTrack) []NetDestructiveChange {
	var out []NetDestructiveChange
	for _, tr := range all {
		if tr.createdInBatch {
			continue
		}
		if tr.dropped {
			out = append(out, NetDestructiveChange{
				Kind: NetDropTable, File: tr.file, Line: tr.line, Column: tr.col,
				Schema: tr.schema, OldTable: tr.origTable,
			})
			continue
		}
		renamedTbl := ""
		if tr.curTable != tr.origTable {
			renamedTbl = tr.curTable
			out = append(out, NetDestructiveChange{
				Kind: NetRenameTable, File: tr.file, Line: tr.line, Column: tr.col,
				Schema: tr.schema, OldTable: tr.origTable, NewTable: tr.curTable,
			})
		}
		for _, ct := range tr.allCols {
			if ct.createdInBatch {
				continue
			}
			if ct.dropped {
				out = append(out, NetDestructiveChange{
					Kind: NetDropColumn, File: ct.file, Line: ct.line, Column: ct.col,
					Schema: tr.schema, OldTable: tr.origTable, NewTable: renamedTbl, OldColumn: ct.origCol,
				})
			} else if ct.curCol != ct.origCol {
				out = append(out, NetDestructiveChange{
					Kind: NetRenameColumn, File: ct.file, Line: ct.line, Column: ct.col,
					Schema: tr.schema, OldTable: tr.origTable, NewTable: renamedTbl,
					OldColumn: ct.origCol, NewColumn: ct.curCol,
				})
			}
		}
	}
	return out
}
