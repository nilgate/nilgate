package domain

import "strings"

// PolicyPredicateInput mô tả đầu vào đánh giá NG-DB-RLS-002 trên trạng thái bảng RLS cuối.
type PolicyPredicateInput struct {
	FinalTables      map[string]FinalTableRLSState
	HasDiffScope     bool
	ExposedSchemas   []string
	PublicReadTables []string
}

// IsPublicOrAnonRole kiểm tra danh sách vai trò của chính sách có bao phủ PUBLIC (mặc định khi rỗng) hoặc anon không.
func IsPublicOrAnonRole(roles []string) bool {
	if len(roles) == 0 {
		return true
	}
	for _, r := range roles {
		norm := normalizeIdent(r)
		if norm == "public" || norm == "anon" {
			return true
		}
	}
	return false
}

// EvaluatePolicyPredicates kiểm tra các chính sách PERMISSIVE hằng luôn đúng cho anon/PUBLIC (NG-DB-RLS-002).
func EvaluatePolicyPredicates(in PolicyPredicateInput) []RLSViolation {
	exposed := buildExposedSchemaSet(in.ExposedSchemas)
	publicRead := buildPublicReadTableSet(in.PublicReadTables)
	var violations []RLSViolation

	for _, tbl := range in.FinalTables {
		if !exposed[tbl.Schema] {
			continue
		}
		for _, pol := range tbl.Policies {
			if in.HasDiffScope && !pol.TouchedInChange {
				continue
			}
			if !pol.Permissive || !IsPublicOrAnonRole(pol.Roles) {
				continue
			}
			sev, ok := evaluatePolicyAlwaysTrueSeverity(tbl, pol, publicRead)
			if !ok {
				continue
			}
			violations = append(violations, RLSViolation{
				RuleID:     RuleIDPermissiveAlwaysTrue,
				Severity:   sev,
				Schema:     tbl.Schema,
				Table:      tbl.Table,
				PolicyName: pol.Name,
				Command:    normalizeCommand(pol.Command),
				Span:       pol.Span,
			})
		}
	}
	SortRLSViolations(violations)
	return violations
}

func evaluatePolicyAlwaysTrueSeverity(tbl FinalTableRLSState, pol PolicyState, publicRead map[string]bool) (string, bool) {
	cmd := normalizeCommand(pol.Command)
	usingTrue := EvalPredicateConstant(pol.UsingExpr) == PredicateAlwaysTrue
	checkTrue := EvalPredicateConstant(pol.WithCheckExpr) == PredicateAlwaysTrue

	switch cmd {
	case CmdSelect:
		if !usingTrue {
			return "", false
		}
		if publicRead[tableKey(tbl.Schema, tbl.Table)] {
			return "", false
		}
		return SeverityInfo, true
	case CmdDelete:
		if !usingTrue {
			return "", false
		}
		return SeverityError, true
	case CmdInsert:
		if !checkTrue {
			return "", false
		}
		return SeverityError, true
	case CmdUpdate, CmdAll:
		if !usingTrue && !checkTrue {
			return "", false
		}
		return SeverityError, true
	default:
		return "", false
	}
}

func buildPublicReadTableSet(entries []string) map[string]bool {
	set := make(map[string]bool, len(entries))
	for _, raw := range entries {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if schemaRaw, tableRaw, hasDot := strings.Cut(trimmed, "."); hasDot {
			schema := normalizeSchema(schemaRaw)
			table := normalizeIdent(tableRaw)
			if table != "" {
				set[tableKey(schema, table)] = true
			}
			continue
		}
		if table := normalizeIdent(trimmed); table != "" {
			set[tableKey(defaultSchemaName, table)] = true
		}
	}
	return set
}
