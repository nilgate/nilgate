package domain

import "slices"

type tableTracker struct {
	schema                    string
	table                     string
	isPartitionChild          bool
	rlsEnabled                bool
	rlsForced                 bool
	policies                  map[string]PolicyState
	hadPermissive             map[PolicyCommand]bool
	droppedPermissiveInChange map[PolicyCommand]bool
	lastDropSpanByCmd         map[PolicyCommand]SourceSpan
	lastDropSeqByCmd          map[PolicyCommand]int
	touchedInChange           bool
	createSpan                SourceSpan
	lastStateSpan             SourceSpan
}

// EvaluateFinalRLSState mô phỏng trạng thái RLS cuối của từng bảng thuộc exposedSchemas (SPEC-012 / BR-028).
func EvaluateFinalRLSState(in FinalRLSInput) FinalRLSResult {
	tables := make(map[string]*tableTracker)
	seq := 0
	for _, ev := range in.BaselineEvents {
		seq++
		applyRLSEvent(tables, ev, false, seq)
	}
	for _, ev := range in.ChangeEvents {
		seq++
		applyRLSEvent(tables, ev, true, seq)
	}

	exposed := buildExposedSchemaSet(in.ExposedSchemas)
	finalTables := make(map[string]FinalTableRLSState, len(tables))
	var violations []RLSViolation

	for key, tr := range tables {
		finalTables[key] = snapshotTableState(tr)
		if !exposed[tr.schema] {
			continue
		}
		if in.HasDiffScope && !tr.touchedInChange {
			continue
		}
		if v, ok := evaluateTableViolation(tr, in.HasDiffScope); ok {
			violations = append(violations, v)
		}
	}
	SortRLSViolations(violations)
	return FinalRLSResult{
		Violations:  violations,
		FinalTables: finalTables,
	}
}

func newTableTracker(schema, table string, isPartitionChild, inChange bool, span SourceSpan) *tableTracker {
	return &tableTracker{
		schema:                    schema,
		table:                     table,
		isPartitionChild:          isPartitionChild,
		policies:                  make(map[string]PolicyState),
		hadPermissive:             make(map[PolicyCommand]bool),
		droppedPermissiveInChange: make(map[PolicyCommand]bool),
		lastDropSpanByCmd:         make(map[PolicyCommand]SourceSpan),
		lastDropSeqByCmd:          make(map[PolicyCommand]int),
		touchedInChange:           inChange,
		createSpan:                span,
		lastStateSpan:             span,
	}
}

func ensureTableTracker(tables map[string]*tableTracker, schema, table string, inChange bool, span SourceSpan) *tableTracker {
	key := tableKey(schema, table)
	if tr, ok := tables[key]; ok {
		return tr
	}
	tr := newTableTracker(schema, table, false, inChange, span)
	tables[key] = tr
	return tr
}

func applyRLSEvent(tables map[string]*tableTracker, ev RLSEvent, inChange bool, seq int) {
	schema := normalizeSchema(ev.Schema)
	table := normalizeIdent(ev.Table)
	if table == "" {
		return
	}
	key := tableKey(schema, table)

	switch ev.Kind {
	case EventCreateTable:
		tables[key] = newTableTracker(schema, table, ev.IsPartitionChild, inChange, ev.Span)
	case EventDropTable:
		delete(tables, key)
	case EventRenameTable, EventSetTableSchema:
		applyTableMove(tables, key, schema, table, ev, inChange)
	case EventEnableRLS:
		tr := ensureTableTracker(tables, schema, table, inChange, ev.Span)
		tr.rlsEnabled = true
		tr.touchedInChange = tr.touchedInChange || inChange
	case EventDisableRLS:
		tr := ensureTableTracker(tables, schema, table, inChange, ev.Span)
		tr.rlsEnabled = false
		tr.lastStateSpan = ev.Span
		tr.touchedInChange = tr.touchedInChange || inChange
	case EventForceRLS:
		tr := ensureTableTracker(tables, schema, table, inChange, ev.Span)
		tr.rlsForced = true
		tr.touchedInChange = tr.touchedInChange || inChange
	case EventNoForceRLS:
		tr := ensureTableTracker(tables, schema, table, inChange, ev.Span)
		tr.rlsForced = false
		tr.touchedInChange = tr.touchedInChange || inChange
	case EventCreatePolicy, EventAlterPolicy, EventDropPolicy, EventRenamePolicy:
		applyPolicyEvent(tables, schema, table, ev, inChange, seq)
	}
}

func applyTableMove(tables map[string]*tableTracker, oldKey, schema, table string, ev RLSEvent, inChange bool) {
	tr, ok := tables[oldKey]
	if !ok {
		tr = newTableTracker(schema, table, false, inChange, ev.Span)
	}
	delete(tables, oldKey)

	if ev.Kind == EventRenameTable {
		if newTable := normalizeIdent(ev.NewTable); newTable != "" {
			tr.table = newTable
		}
		if inChange && !tr.rlsEnabled {
			tr.lastStateSpan = ev.Span
		}
	} else {
		if newSchema := normalizeIdent(ev.NewSchema); newSchema != "" {
			tr.schema = newSchema
		}
		tr.lastStateSpan = ev.Span
		if inChange {
			for name, pol := range tr.policies {
				pol.TouchedInChange = true
				tr.policies[name] = pol
			}
		}
	}
	tr.touchedInChange = tr.touchedInChange || inChange
	tables[tableKey(tr.schema, tr.table)] = tr
}

func evaluateTableViolation(tr *tableTracker, hasDiffScope bool) (RLSViolation, bool) {
	if !tr.rlsEnabled {
		if tr.isPartitionChild {
			return RLSViolation{}, false
		}
		return RLSViolation{
			RuleID:   RuleIDTableMissingRLS,
			Severity: SeverityError,
			Schema:   tr.schema,
			Table:    tr.table,
			Span:     tr.lastStateSpan,
		}, true
	}

	covered := make(map[PolicyCommand]bool, len(atomicPolicyCommands))
	for _, pol := range tr.policies {
		if !pol.Permissive {
			continue
		}
		for _, atomicCmd := range expandCommands(pol.Command) {
			covered[atomicCmd] = true
		}
	}

	var lost []PolicyCommand
	var dropSpan SourceSpan
	latestSeq := -1
	for _, atomicCmd := range atomicPolicyCommands {
		wasDropped := tr.hadPermissive[atomicCmd] && (!hasDiffScope || tr.droppedPermissiveInChange[atomicCmd])
		if !wasDropped || covered[atomicCmd] {
			continue
		}
		lost = append(lost, atomicCmd)
		if tr.lastDropSeqByCmd[atomicCmd] >= latestSeq {
			latestSeq = tr.lastDropSeqByCmd[atomicCmd]
			dropSpan = tr.lastDropSpanByCmd[atomicCmd]
		}
	}
	if len(lost) == 0 {
		return RLSViolation{}, false
	}
	return RLSViolation{
		RuleID:       RuleIDAllPoliciesDropped,
		Severity:     SeverityWarning,
		Schema:       tr.schema,
		Table:        tr.table,
		LostCommands: lost,
		Span:         dropSpan,
	}, true
}

func snapshotTableState(tr *tableTracker) FinalTableRLSState {
	policies := make(map[string]PolicyState, len(tr.policies))
	for k, pol := range tr.policies {
		copied := pol
		copied.Roles = slices.Clone(pol.Roles)
		policies[k] = copied
	}
	return FinalTableRLSState{
		Schema:           tr.schema,
		Table:            tr.table,
		IsPartitionChild: tr.isPartitionChild,
		RLSEnabled:       tr.rlsEnabled,
		RLSForced:        tr.rlsForced,
		Policies:         policies,
		TouchedInChange:  tr.touchedInChange,
		CreateSpan:       tr.createSpan,
		LastStateSpan:    tr.lastStateSpan,
	}
}
