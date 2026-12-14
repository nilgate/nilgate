package domain

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

func diffPrimaryKey(finalTbl, targetTbl *TableModel) []DriftItem {
	qTable := qualifiedTableSQL(targetTbl.Schema, targetTbl.Name)
	fPK, tPK := finalTbl.PrimaryKey, targetTbl.PrimaryKey
	switch {
	case fPK == nil && tPK == nil:
		return nil
	case fPK == nil && tPK != nil:
		ddl := fmt.Sprintf("ALTER TABLE %s ADD CONSTRAINT %s PRIMARY KEY (%s);", qTable, quotePGIdent(tPK.Name), quoteIdentList(tPK.Columns))
		return []DriftItem{{Kind: DriftPrimaryKeyMissing, Schema: targetTbl.Schema, Table: targetTbl.Name, ObjectName: tPK.Name, ExpectedMeta: strings.Join(tPK.Columns, ","), ActualMeta: "absent", SuggestedDDL: ddl}}
	case fPK != nil && tPK == nil:
		ddl := fmt.Sprintf("ALTER TABLE %s DROP CONSTRAINT %s;", qTable, quotePGIdent(fPK.Name))
		return []DriftItem{{Kind: DriftPrimaryKeyExtra, Schema: finalTbl.Schema, Table: finalTbl.Name, ObjectName: fPK.Name, ExpectedMeta: "absent", ActualMeta: strings.Join(fPK.Columns, ","), SuggestedDDL: ddl}}
	case !slices.Equal(fPK.Columns, tPK.Columns):
		return []DriftItem{{Kind: DriftPrimaryKeyMismatch, Schema: targetTbl.Schema, Table: targetTbl.Name, ObjectName: tPK.Name, Attribute: "columns", ExpectedMeta: strings.Join(tPK.Columns, ","), ActualMeta: strings.Join(fPK.Columns, ",")}}
	default:
		return nil
	}
}

func diffUniqueConstraints(finalTbl, targetTbl *TableModel) []DriftItem {
	var items []DriftItem
	qTable := qualifiedTableSQL(targetTbl.Schema, targetTbl.Name)
	finalBySig := make(map[string]*UniqueConstraintModel, len(finalTbl.UniqueConstraints))
	for _, u := range finalTbl.UniqueConstraints {
		if sig := uniqueSignature(u); finalBySig[sig] == nil || u.Name < finalBySig[sig].Name {
			finalBySig[sig] = u
		}
	}
	targetBySig := make(map[string]*UniqueConstraintModel, len(targetTbl.UniqueConstraints))
	for _, u := range targetTbl.UniqueConstraints {
		sig := uniqueSignature(u)
		if targetBySig[sig] == nil || u.Name < targetBySig[sig].Name {
			targetBySig[sig] = u
		}
		if _, ok := finalBySig[sig]; !ok {
			items = append(items, DriftItem{
				Kind: DriftUniqueMissing, Schema: targetTbl.Schema, Table: targetTbl.Name, ObjectName: u.Name,
				ExpectedMeta: strings.Join(u.Columns, ","), ActualMeta: "absent",
				SuggestedDDL: fmt.Sprintf("ALTER TABLE %s ADD CONSTRAINT %s UNIQUE (%s);", qTable, quotePGIdent(u.Name), quoteIdentList(u.Columns)),
			})
		}
	}
	for sig, u := range finalBySig {
		if _, ok := targetBySig[sig]; !ok {
			items = append(items, DriftItem{
				Kind: DriftUniqueExtra, Schema: finalTbl.Schema, Table: finalTbl.Name, ObjectName: u.Name,
				ExpectedMeta: "absent", ActualMeta: strings.Join(u.Columns, ","),
				SuggestedDDL: fmt.Sprintf("ALTER TABLE %s DROP CONSTRAINT %s;", qTable, quotePGIdent(u.Name)),
			})
		}
	}
	return items
}

func diffForeignKeys(finalTbl, targetTbl *TableModel) []DriftItem {
	var items []DriftItem
	qTable := qualifiedTableSQL(targetTbl.Schema, targetTbl.Name)
	finalBySig := make(map[string]*ForeignKeyModel, len(finalTbl.ForeignKeys))
	for _, fk := range finalTbl.ForeignKeys {
		if sig := fkRelationSignature(fk); finalBySig[sig] == nil || fk.Name < finalBySig[sig].Name {
			finalBySig[sig] = fk
		}
	}
	targetBySig := make(map[string]*ForeignKeyModel, len(targetTbl.ForeignKeys))
	for _, tFK := range targetTbl.ForeignKeys {
		sig := fkRelationSignature(tFK)
		if targetBySig[sig] == nil || tFK.Name < targetBySig[sig].Name {
			targetBySig[sig] = tFK
		}
		fFK, ok := finalBySig[sig]
		if !ok {
			items = append(items, DriftItem{
				Kind: DriftForeignKeyMissing, Schema: targetTbl.Schema, Table: targetTbl.Name, ObjectName: tFK.Name,
				ExpectedMeta: sig, ActualMeta: "absent",
				SuggestedDDL: fmt.Sprintf("ALTER TABLE %s ADD CONSTRAINT %s FOREIGN KEY (%s) REFERENCES %s (%s) ON DELETE %s ON UPDATE %s NOT VALID;",
					qTable, quotePGIdent(tFK.Name), quoteIdentList(tFK.Columns),
					qualifiedTableSQL(tFK.RefSchema, tFK.RefTable), quoteIdentList(tFK.RefColumns), tFK.OnDelete, tFK.OnUpdate),
			})
			continue
		}
		if fFK.OnDelete != tFK.OnDelete {
			items = append(items, DriftItem{
				Kind: DriftForeignKeyMismatch, Schema: targetTbl.Schema, Table: targetTbl.Name, ObjectName: tFK.Name,
				Attribute: "on_delete", ExpectedMeta: tFK.OnDelete, ActualMeta: fFK.OnDelete,
			})
		}
		if fFK.OnUpdate != tFK.OnUpdate {
			items = append(items, DriftItem{
				Kind: DriftForeignKeyMismatch, Schema: targetTbl.Schema, Table: targetTbl.Name, ObjectName: tFK.Name,
				Attribute: "on_update", ExpectedMeta: tFK.OnUpdate, ActualMeta: fFK.OnUpdate,
			})
		}
	}
	for sig, fFK := range finalBySig {
		if _, ok := targetBySig[sig]; !ok {
			items = append(items, DriftItem{
				Kind: DriftForeignKeyExtra, Schema: finalTbl.Schema, Table: finalTbl.Name, ObjectName: fFK.Name,
				ExpectedMeta: "absent", ActualMeta: sig,
				SuggestedDDL: fmt.Sprintf("ALTER TABLE %s DROP CONSTRAINT %s;", qTable, quotePGIdent(fFK.Name)),
			})
		}
	}
	return items
}

func diffIndexes(finalTbl, targetTbl *TableModel) []DriftItem {
	var items []DriftItem
	matchedFinal := make(map[string]bool, len(finalTbl.Indexes))
	matchedTarget := make(map[string]bool, len(targetTbl.Indexes))

	for name, tIdx := range targetTbl.Indexes {
		if fIdx, ok := finalTbl.Indexes[name]; ok {
			matchedFinal[name], matchedTarget[name] = true, true
			items = append(items, diffMatchedIndex(targetTbl, fIdx, tIdx)...)
		}
	}

	unmatchedFinalBySig := make(map[string][]string)
	for _, name := range sortedIndexMapKeys(finalTbl.Indexes) {
		if !matchedFinal[name] {
			sig := indexSignature(finalTbl.Indexes[name])
			unmatchedFinalBySig[sig] = append(unmatchedFinalBySig[sig], name)
		}
	}
	for _, name := range sortedIndexMapKeys(targetTbl.Indexes) {
		if !matchedTarget[name] {
			sig := indexSignature(targetTbl.Indexes[name])
			if list := unmatchedFinalBySig[sig]; len(list) > 0 {
				matchedTarget[name], matchedFinal[list[0]] = true, true
				unmatchedFinalBySig[sig] = list[1:]
			}
		}
	}

	for name, tIdx := range targetTbl.Indexes {
		if !matchedTarget[name] {
			items = append(items, DriftItem{
				Kind: DriftIndexMissing, Schema: targetTbl.Schema, Table: targetTbl.Name, ObjectName: tIdx.Name,
				ExpectedMeta: tIdx.Method, ActualMeta: "absent",
				SuggestedDDL: suggestMissingIndexDDL(targetTbl, tIdx),
			})
		}
	}
	for name, fIdx := range finalTbl.Indexes {
		if !matchedFinal[name] {
			items = append(items, DriftItem{
				Kind: DriftIndexExtra, Schema: finalTbl.Schema, Table: finalTbl.Name, ObjectName: fIdx.Name,
				ExpectedMeta: "absent", ActualMeta: fIdx.Method,
				SuggestedDDL: fmt.Sprintf("DROP INDEX CONCURRENTLY IF EXISTS %s.%s;", quotePGIdent(finalTbl.Schema), quotePGIdent(fIdx.Name)),
			})
		}
	}
	return items
}

func diffMatchedIndex(tbl *TableModel, fIdx, tIdx *IndexModel) []DriftItem {
	var items []DriftItem
	add := func(attr, exp, act string) {
		items = append(items, DriftItem{
			Kind: DriftIndexMismatch, Schema: tbl.Schema, Table: tbl.Name, ObjectName: tIdx.Name,
			Attribute: attr, ExpectedMeta: exp, ActualMeta: act,
		})
	}
	if fIdx.Unique != tIdx.Unique {
		add("unique", strconv.FormatBool(tIdx.Unique), strconv.FormatBool(fIdx.Unique))
	}
	if fIdx.Method != tIdx.Method {
		add("method", tIdx.Method, fIdx.Method)
	}
	if !slices.Equal(fIdx.Keys, tIdx.Keys) {
		add("keys", "snapshot_keys", "modified_keys")
	}
	if foldUnquotedSQLCase(fIdx.WherePredicate) != foldUnquotedSQLCase(tIdx.WherePredicate) {
		switch {
		case tIdx.WherePredicate == "":
			add("where_predicate", "absent", "present")
		case fIdx.WherePredicate == "":
			add("where_predicate", "present", "absent")
		default:
			add("where_predicate", "snapshot_predicate", "modified_predicate")
		}
	}
	return items
}

func suggestMissingIndexDDL(tbl *TableModel, idx *IndexModel) string {
	if idx.WherePredicate != "" || !isPureColumnIndex(idx) {
		return ""
	}
	unique := ""
	if idx.Unique {
		unique = "UNIQUE "
	}
	using := ""
	if idx.Method != "" && idx.Method != "btree" {
		using = " USING " + idx.Method
	}
	cols := make([]string, len(idx.Keys))
	for i, k := range idx.Keys {
		cols[i] = quotePGIdent(k.Column)
		if k.Desc {
			cols[i] += " DESC"
		}
	}
	qTable := qualifiedTableSQL(tbl.Schema, tbl.Name)
	if tbl.IsPartitioned {
		return fmt.Sprintf("CREATE %sINDEX %s ON ONLY %s%s (%s);", unique, quotePGIdent(idx.Name), qTable, using, strings.Join(cols, ", "))
	}
	return fmt.Sprintf("CREATE %sINDEX CONCURRENTLY %s ON %s%s (%s);", unique, quotePGIdent(idx.Name), qTable, using, strings.Join(cols, ", "))
}

func isPureColumnIndex(idx *IndexModel) bool {
	return len(idx.Keys) > 0 && !slices.ContainsFunc(idx.Keys, func(k IndexKey) bool { return k.Column == "" || k.Expression != "" })
}

func uniqueSignature(u *UniqueConstraintModel) string {
	return strings.Join(u.Columns, ",") + "|nnd=" + strconv.FormatBool(u.NullsNotDistinct)
}

func fkRelationSignature(fk *ForeignKeyModel) string {
	return strings.Join(fk.Columns, ",") + "->" + fk.RefSchema + "." + fk.RefTable + "(" + strings.Join(fk.RefColumns, ",") + ")"
}

func indexSignature(idx *IndexModel) string {
	parts := make([]string, len(idx.Keys))
	for i, k := range idx.Keys {
		parts[i] = fmt.Sprintf("%s|%s|%t|%t|%t|%s", k.Column, k.Expression, k.Desc, k.NullsFirst, k.HasNullsOrder, k.OpClass)
	}
	return fmt.Sprintf("%t|%s|%s|%s", idx.Unique, idx.Method, strings.Join(parts, ";"), idx.WherePredicate)
}

func quoteIdentList(cols []string) string {
	quoted := make([]string, len(cols))
	for i, c := range cols {
		quoted[i] = quotePGIdent(c)
	}
	return strings.Join(quoted, ", ")
}
