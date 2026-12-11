package application

import (
	"slices"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

func selectDDLScanTargets(
	in VerifyGraphInput,
	base, cur SnapshotLoadResult,
	graphRes domain.GraphVerifyResult,
) []string {
	existing := collectExistingMigrationSQL(cur.Graph, graphRes)
	if len(existing) == 0 {
		return []string{}
	}
	if !in.HasDiffScope {
		return existing
	}
	changed, deleted := buildChangedSQLFilter(in, base, cur)
	targets := make([]string, 0, len(existing))
	for _, f := range existing {
		if changed[f] && !deleted[f] {
			targets = append(targets, f)
		}
	}
	return targets
}

func selectOutOfBandTargets(
	in VerifyGraphInput,
	base, cur SnapshotLoadResult,
	outOfBandSQL []string,
) []string {
	deduped := dedupeSortedNonEmpty(outOfBandSQL)
	if len(deduped) == 0 {
		return []string{}
	}
	if !in.HasDiffScope {
		return deduped
	}
	changed, deleted := buildChangedSQLFilter(in, base, cur)
	targets := make([]string, 0, len(deduped))
	for _, f := range deduped {
		if changed[f] && !deleted[f] {
			targets = append(targets, f)
		}
	}
	return targets
}

func collectExistingMigrationSQL(graph domain.MigrationGraph, graphRes domain.GraphVerifyResult) []string {
	seen := make(map[string]bool, len(graph.Artifacts)+len(graph.OrphanFiles))
	ordered := make([]string, 0, len(graph.Artifacts))

	for _, a := range graphRes.Ordered {
		if a.HasSQL && a.SQLPath != "" && !seen[a.SQLPath] {
			seen[a.SQLPath] = true
			ordered = append(ordered, a.SQLPath)
		}
	}

	var extras []string
	for _, a := range graph.Artifacts {
		if a.HasSQL && a.SQLPath != "" && !seen[a.SQLPath] {
			seen[a.SQLPath] = true
			extras = append(extras, a.SQLPath)
		}
	}
	for _, f := range graph.OrphanFiles {
		if f != "" && strings.HasSuffix(strings.ToLower(f), ".sql") && !seen[f] {
			seen[f] = true
			extras = append(extras, f)
		}
	}
	slices.Sort(extras)
	return append(ordered, extras...)
}

func buildChangedSQLFilter(in VerifyGraphInput, base, cur SnapshotLoadResult) (map[string]bool, map[string]bool) {
	baseHash := sqlHashMap(base.Graph.Artifacts)
	curHash := sqlHashMap(cur.Graph.Artifacts)

	changed := make(map[string]bool, len(in.Changes)+len(in.ChangedFiles))
	deleted := make(map[string]bool)
	crlfOnly := make(map[string]bool)

	for _, ch := range in.Changes {
		if ch.Path == "" {
			continue
		}
		if ch.Op == domain.ChangeDeleted {
			deleted[ch.Path] = true
			continue
		}
		if ch.Op == domain.ChangeModified {
			if bH, okB := baseHash[ch.Path]; okB {
				if cH, okC := curHash[ch.Path]; okC && bH == cH {
					crlfOnly[ch.Path] = true
					continue
				}
			}
		}
		changed[ch.Path] = true
	}
	for _, f := range in.ChangedFiles {
		if f == "" || deleted[f] || crlfOnly[f] {
			continue
		}
		changed[f] = true
	}
	return changed, deleted
}

func sqlHashMap(artifacts []domain.MigrationArtifact) map[string]string {
	out := make(map[string]string, len(artifacts))
	for _, a := range artifacts {
		if a.HasSQL && a.SQLPath != "" && a.SQLContentHash != "" {
			out[a.SQLPath] = a.SQLContentHash
		}
	}
	return out
}

func dedupeSortedNonEmpty(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	cp := make([]string, 0, len(items))
	for _, item := range items {
		if item != "" {
			cp = append(cp, item)
		}
	}
	slices.Sort(cp)
	return slices.Compact(cp)
}
