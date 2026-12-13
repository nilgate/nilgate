package db

import (
	"context"
	"slices"
	"strings"

	"github.com/nilgate/nilgate/internal/config"
	mgapp "github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	mgdomain "github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
	rlsapp "github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/application"
	rlsinfra "github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/infrastructure"
	rlspres "github.com/nilgate/nilgate/internal/groups/db/features/rls-guard/presentation"
)

func runRLSGuard(
	ctx context.Context,
	workDir, lang string,
	dbPolicy config.DBPolicy,
	baseRef string,
	verifyOut mgapp.VerifyGraphOutput,
	graphIncomplete, hasDiffScope bool,
) rlspres.MappedRLSResult {
	if graphIncomplete || !verifyOut.GraphResult.Valid {
		return rlspres.MappedRLSResult{}
	}
	if strings.EqualFold(strings.TrimSpace(dbPolicy.RLS.Mode), "off") {
		return rlspres.MappedRLSResult{}
	}

	baselinePaths, historyPaths, changePaths := buildRLSSQLPaths(verifyOut, baseRef, hasDiffScope)
	if hasDiffScope && len(changePaths) == 0 {
		return rlspres.MappedRLSResult{}
	}
	if len(baselinePaths) == 0 && len(historyPaths) == 0 && len(changePaths) == 0 {
		return rlspres.MappedRLSResult{}
	}

	adapter := rlsinfra.NewFSRlsGuardAdapter(workDir)
	out := rlsapp.NewEvaluateRLSUseCase(adapter).Execute(ctx, rlsapp.EvaluateRLSInput{
		Mode:             dbPolicy.RLS.Mode,
		BaseRef:          baseRef,
		HasDiffScope:     hasDiffScope,
		ExposedSchemas:   dbPolicy.RLS.ExposedSchemas,
		PublicReadTables: dbPolicy.RLS.PublicReadTables,
		BaselineSQLPaths: baselinePaths,
		HistorySQLPaths:  historyPaths,
		ChangeSQLPaths:   changePaths,
	})
	return rlspres.MapRLSOutput(lang, out)
}

func buildRLSSQLPaths(verifyOut mgapp.VerifyGraphOutput, baseRef string, hasDiffScope bool) (baseline, history, change []string) {
	orderedSQL := collectOrderedSQLPaths(verifyOut.GraphResult.Ordered)
	oobSorted := slices.Clone(verifyOut.OutOfBandTargets)
	slices.Sort(oobSorted)
	oobSorted = slices.Compact(oobSorted)

	if !hasDiffScope || strings.TrimSpace(baseRef) == "" {
		all := mergeUniqueOrdered(orderedSQL, oobSorted)
		return nil, all, all
	}

	changeSet := make(map[string]bool, len(verifyOut.DDLScanTargets)+len(oobSorted))
	for _, p := range verifyOut.DDLScanTargets {
		changeSet[p] = true
	}
	for _, p := range oobSorted {
		changeSet[p] = true
	}

	change = make([]string, 0, len(changeSet))
	seenChange := make(map[string]bool, len(changeSet))
	for _, p := range orderedSQL {
		if changeSet[p] && !seenChange[p] {
			seenChange[p] = true
			change = append(change, p)
		}
	}
	var extraDDL []string
	for _, p := range verifyOut.DDLScanTargets {
		if !seenChange[p] {
			extraDDL = append(extraDDL, p)
		}
	}
	slices.Sort(extraDDL)
	change = mergeUniqueOrdered(change, extraDDL)
	change = mergeUniqueOrdered(change, oobSorted)

	return orderedSQL, orderedSQL, change
}

func collectOrderedSQLPaths(ordered []mgdomain.MigrationArtifact) []string {
	out := make([]string, 0, len(ordered))
	seen := make(map[string]bool, len(ordered))
	for _, art := range ordered {
		if !art.HasSQL || art.SQLPath == "" || seen[art.SQLPath] {
			continue
		}
		seen[art.SQLPath] = true
		out = append(out, art.SQLPath)
	}
	return out
}

func mergeUniqueOrdered(base, extra []string) []string {
	if len(extra) == 0 {
		return base
	}
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, p := range base {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range extra {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}
