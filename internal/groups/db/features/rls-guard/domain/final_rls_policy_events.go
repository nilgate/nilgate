package domain

func applyPolicyEvent(tables map[string]*tableTracker, schema, table string, ev RLSEvent, inChange bool, seq int) {
	policyName := normalizeIdent(ev.PolicyName)
	if policyName == "" {
		return
	}
	tr := ensureTableTracker(tables, schema, table, inChange, ev.Span)
	tr.touchedInChange = tr.touchedInChange || inChange

	switch ev.Kind {
	case EventCreatePolicy:
		applyCreatePolicy(tr, policyName, ev, inChange)
	case EventAlterPolicy:
		applyAlterPolicy(tr, policyName, ev, inChange)
	case EventDropPolicy:
		applyDropPolicy(tr, policyName, ev, inChange, seq)
	case EventRenamePolicy:
		applyRenamePolicy(tr, policyName, ev, inChange)
	}
}

func applyCreatePolicy(tr *tableTracker, policyName string, ev RLSEvent, inChange bool) {
	cmd := normalizeCommand(ev.Command)
	perm := !ev.Restrictive
	tr.policies[policyName] = PolicyState{
		Name:            policyName,
		Permissive:      perm,
		Command:         cmd,
		Roles:           normalizeRoles(ev.Roles),
		UsingExpr:       ev.UsingExpr,
		WithCheckExpr:   ev.WithCheckExpr,
		Span:            ev.Span,
		TouchedInChange: inChange,
	}
	if perm {
		for _, atomicCmd := range expandCommands(cmd) {
			tr.hadPermissive[atomicCmd] = true
		}
	}
}

func applyAlterPolicy(tr *tableTracker, policyName string, ev RLSEvent, inChange bool) {
	pol, ok := tr.policies[policyName]
	if !ok {
		return
	}
	if ev.HasRolesUpdate || len(ev.Roles) > 0 {
		pol.Roles = normalizeRoles(ev.Roles)
	}
	if ev.HasUsingUpdate || ev.UsingExpr != "" {
		pol.UsingExpr = ev.UsingExpr
	}
	if ev.HasCheckUpdate || ev.WithCheckExpr != "" {
		pol.WithCheckExpr = ev.WithCheckExpr
	}
	pol.Span = ev.Span
	pol.TouchedInChange = pol.TouchedInChange || inChange
	tr.policies[policyName] = pol
}

func applyDropPolicy(tr *tableTracker, policyName string, ev RLSEvent, inChange bool, seq int) {
	pol, ok := tr.policies[policyName]
	if !ok {
		return
	}
	delete(tr.policies, policyName)
	if !pol.Permissive {
		return
	}
	for _, atomicCmd := range expandCommands(pol.Command) {
		tr.hadPermissive[atomicCmd] = true
		if inChange {
			tr.droppedPermissiveInChange[atomicCmd] = true
		}
		tr.lastDropSpanByCmd[atomicCmd] = ev.Span
		tr.lastDropSeqByCmd[atomicCmd] = seq
	}
}

func applyRenamePolicy(tr *tableTracker, policyName string, ev RLSEvent, inChange bool) {
	newName := normalizeIdent(ev.NewPolicyName)
	pol, ok := tr.policies[policyName]
	if !ok || newName == "" {
		return
	}
	delete(tr.policies, policyName)
	pol.Name = newName
	pol.TouchedInChange = pol.TouchedInChange || inChange
	tr.policies[newName] = pol
}
