package domain

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

func normalizeSnapshotTables(snap *SnapshotRefModel) map[string]SnapshotTableRef {
	out := make(map[string]SnapshotTableRef)
	if snap == nil {
		return out
	}
	for k, tbl := range snap.Tables {
		key := canonicalTxTableKey(tbl.Schema, tbl.Name)
		if key == "" {
			key = normalizeQualifiedKey(k)
		}
		if key != "" {
			out[key] = tbl
		}
	}
	return out
}

func matchSnapshotStaleRefs(c NetDestructiveChange, snapTables map[string]SnapshotTableRef) []StaleRefViolation {
	var out []StaleRefViolation
	oldKey := c.Schema + "." + c.OldTable
	if c.Kind == NetDropTable || c.Kind == NetRenameTable {
		if _, exists := snapTables[oldKey]; exists {
			out = append(out, newStaleViolation(StaleSourceSnapshot, c, c.File, c.Line, c.Column, oldKey))
		}
		return out
	}
	keys := []string{oldKey}
	if c.NewTable != "" && c.NewTable != c.OldTable {
		keys = append(keys, c.Schema+"."+c.NewTable)
	}
	for _, tk := range keys {
		tbl, exists := snapTables[tk]
		if !exists {
			continue
		}
		if containsIdent(tbl.Columns, c.OldColumn) {
			out = append(out, newStaleViolation(StaleSourceSnapshot, c, c.File, c.Line, c.Column, tk+"."+c.OldColumn))
		}
		for _, idx := range sortedMapKeys(tbl.IndexColumns) {
			if containsIdent(tbl.IndexColumns[idx], c.OldColumn) {
				out = append(out, newStaleViolation(StaleSourceSnapshot, c, c.File, c.Line, c.Column, "index:"+idx))
			}
		}
		for _, con := range sortedMapKeys(tbl.ConstraintColumns) {
			if containsIdent(tbl.ConstraintColumns[con], c.OldColumn) {
				out = append(out, newStaleViolation(StaleSourceSnapshot, c, c.File, c.Line, c.Column, "constraint:"+con))
			}
		}
	}
	return out
}

func matchSchemaObjectStaleRefs(c NetDestructiveChange, refs []RemainingRefItem) []StaleRefViolation {
	var out []StaleRefViolation
	oldKey := c.Schema + "." + c.OldTable
	newKey := ""
	if c.NewTable != "" {
		newKey = c.Schema + "." + c.NewTable
	}
	for _, r := range refs {
		ownKey := canonicalTxTableKey(r.Schema, r.Table)
		refKey := canonicalTxTableKey(r.RefSchema, r.RefTable)
		label := r.Kind + ":" + cleanTxIdent(r.Name)
		switch c.Kind {
		case NetDropTable:
			if ownKey != oldKey && refKey == oldKey {
				out = append(out, newStaleViolation(StaleSourceSchemaObject, c, r.File, r.Line, 0, label))
			}
		case NetRenameTable:
			if ownKey == oldKey || refKey == oldKey {
				out = append(out, newStaleViolation(StaleSourceSchemaObject, c, r.File, r.Line, 0, label))
			}
		case NetDropColumn, NetRenameColumn:
			ownHit := (ownKey == oldKey || (newKey != "" && ownKey == newKey)) && containsIdent(r.Columns, c.OldColumn)
			refHit := (refKey == oldKey || (newKey != "" && refKey == newKey)) && containsIdent(r.RefColumns, c.OldColumn)
			if ownHit || refHit {
				out = append(out, newStaleViolation(StaleSourceSchemaObject, c, r.File, r.Line, 0, label))
			}
		}
	}
	return out
}

func matchTSStaticStaleRefs(c NetDestructiveChange, refs []TSStaticReference) []StaleRefViolation {
	var out []StaleRefViolation
	for _, r := range refs {
		if !matchesTSTable(c, r) {
			continue
		}
		obj := r.TableName
		if r.PropertyName != "" {
			obj += "." + r.PropertyName
		}
		if c.Kind == NetDropTable || c.Kind == NetRenameTable {
			out = append(out, newStaleViolation(StaleSourceTypeScript, c, r.File, r.Line, r.Column, obj))
		} else if matchesTSColumn(c.OldColumn, r.SQLColumnName, r.PropertyName) {
			out = append(out, newStaleViolation(StaleSourceTypeScript, c, r.File, r.Line, r.Column, obj))
		}
	}
	return out
}

func matchDynamicQueryGaps(changes []NetDestructiveChange, dynRefs []TSDynamicQueryRef) []DomainDynamicRefGap {
	affected := make(map[string]bool)
	for _, c := range changes {
		affected[c.OldTable] = true
		affected[c.Schema+"."+c.OldTable] = true
		if c.NewTable != "" {
			affected[c.NewTable] = true
			affected[c.Schema+"."+c.NewTable] = true
		}
	}
	seen := make(map[string]bool)
	var gaps []DomainDynamicRefGap
	for _, d := range dynRefs {
		for _, rawTbl := range d.ReferencedTables {
			cleanTbl := cleanTxIdent(rawTbl)
			qualKey := normalizeQualifiedKey(rawTbl)
			if !affected[cleanTbl] && !affected[qualKey] {
				continue
			}
			dedup := d.File + ":" + strconv.Itoa(d.Line) + ":" + d.Construct + ":" + cleanTbl
			if seen[dedup] {
				continue
			}
			seen[dedup] = true
			gaps = append(gaps, DomainDynamicRefGap{
				Category: "dynamicQueryRef", File: d.File, Line: d.Line, Column: d.Column,
				Construct: d.Construct, Table: cleanTbl,
			})
		}
	}
	slices.SortFunc(gaps, func(a, b DomainDynamicRefGap) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Table, b.Table), cmp.Compare(a.Construct, b.Construct))
	})
	return gaps
}

func matchesTSTable(c NetDestructiveChange, r TSStaticReference) bool {
	if r.Schema != "" && normalizeTxSchema(r.Schema) != c.Schema {
		return false
	}
	tbl := cleanTxIdent(r.TableName)
	return tbl == c.OldTable || (c.NewTable != "" && (c.Kind == NetDropColumn || c.Kind == NetRenameColumn) && tbl == c.NewTable)
}

func matchesTSColumn(oldCol, sqlCol, propName string) bool {
	if cleanSQL := cleanTxIdent(sqlCol); cleanSQL != "" {
		return cleanSQL == oldCol
	}
	if propName == "" {
		return false
	}
	return cleanTxIdent(propName) == oldCol || camelToSnake(propName) == oldCol ||
		strings.ReplaceAll(cleanTxIdent(propName), "_", "") == strings.ReplaceAll(oldCol, "_", "")
}

func camelToSnake(s string) string {
	var b strings.Builder
	for i, r := range s {
		if r >= 'A' && r <= 'Z' {
			if i > 0 && s[i-1] != '_' && s[i-1] >= 'a' && s[i-1] <= 'z' {
				b.WriteByte('_')
			}
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func newStaleViolation(src StaleRefSourceKind, c NetDestructiveChange, file string, line, col int, obj string) StaleRefViolation {
	return StaleRefViolation{
		Source: src, ChangeKind: c.Kind, File: file, Line: line, Column: col,
		Schema: c.Schema, OldTable: c.OldTable, NewTable: c.NewTable,
		OldColumn: c.OldColumn, NewColumn: c.NewColumn,
		ReferencingObject: obj, NeedsExpandContract: true,
	}
}

func containsIdent(list []string, target string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return cleanTxIdent(s) == target })
}

func sortedMapKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func normalizeQualifiedKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if dot := strings.IndexByte(trimmed, '.'); dot >= 0 {
		return canonicalTxTableKey(trimmed[:dot], trimmed[dot+1:])
	}
	return canonicalTxTableKey("public", trimmed)
}

func netChangeKey(c NetDestructiveChange) string {
	return string(c.Kind) + "|" + c.Schema + "|" + c.OldTable + "|" + c.OldColumn
}

func sortNetChanges(changes []NetDestructiveChange) {
	slices.SortFunc(changes, func(a, b NetDestructiveChange) int {
		return cmp.Or(cmp.Compare(a.Schema, b.Schema), cmp.Compare(a.OldTable, b.OldTable), cmp.Compare(a.OldColumn, b.OldColumn), cmp.Compare(a.Kind, b.Kind))
	})
}

func sortStaleViolations(vs []StaleRefViolation) {
	slices.SortFunc(vs, func(a, b StaleRefViolation) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.ReferencingObject, b.ReferencingObject))
	})
}
