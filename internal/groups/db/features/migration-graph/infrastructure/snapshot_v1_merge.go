package infrastructure

import (
	"bytes"
	"maps"
	"slices"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

type parentEntityOutcome struct {
	deleted bool
	entity  DrizzleV1Entity
}

// RebuildV1States xác thực DAG v1 và tái dựng trạng thái lược đồ qua chuỗi gốc + chênh lệch + hợp nhất.
func RebuildV1States(graph domain.MigrationGraph, rawSnapshots map[string][]byte) RebuiltV1Result {
	gr := domain.VerifyDrizzleDAGV1(graph)
	if !gr.Valid {
		return RebuiltV1Result{GraphResult: gr}
	}
	statesByNode := make(map[string]RebuiltV1Snapshot, len(gr.Ordered))
	if len(gr.Ordered) == 0 {
		return RebuiltV1Result{GraphResult: gr, StatesByNode: statesByNode}
	}

	ancestors := make(map[string]map[string]bool, len(gr.Ordered))
	topoRank := make(map[string]int, len(gr.Ordered))
	hasChild := make(map[string]bool, len(gr.Ordered))

	for idx, node := range gr.Ordered {
		topoRank[node.ID] = idx
		parents := realV1ParentIDs(node.PrevIDs)
		ancestors[node.ID] = collectNodeAncestors(node.ID, parents, ancestors, hasChild)

		payload, ok := parseV1SnapshotPayload(rawSnapshots[node.ID])
		if !ok {
			return invalidRebuildResult(gr, node.SnapshotPath)
		}
		entities, ok := resolveNodeEntitiesV1(parents, payload, statesByNode, ancestors, topoRank)
		if !ok {
			return invalidRebuildResult(gr, node.SnapshotPath)
		}
		statesByNode[node.ID] = buildRebuiltSnapshot(node.ID, node.Tag, entities)
	}

	headState, hasSingleHead := resolveSingleHeadV1(gr.Ordered, hasChild, statesByNode)
	return RebuiltV1Result{
		GraphResult:   gr,
		StatesByNode:  statesByNode,
		HeadState:     headState,
		HasSingleHead: hasSingleHead,
	}
}

func invalidRebuildResult(gr domain.GraphVerifyResult, file string) RebuiltV1Result {
	return RebuiltV1Result{
		GraphResult: gr,
		Unsupported: &application.MetadataDiagnostic{Kind: application.ReasonInvalidJSON, File: file},
	}
}

func collectNodeAncestors(nodeID string, parents []string, ancestors map[string]map[string]bool, hasChild map[string]bool) map[string]bool {
	anc := map[string]bool{nodeID: true}
	for _, p := range parents {
		hasChild[p] = true
		for a := range ancestors[p] {
			anc[a] = true
		}
	}
	return anc
}

func resolveNodeEntitiesV1(
	parents []string,
	payload parsedV1Payload,
	statesByNode map[string]RebuiltV1Snapshot,
	ancestors map[string]map[string]bool,
	topoRank map[string]int,
) (map[string]DrizzleV1Entity, bool) {
	if payload.hasDDL && !payload.hasDelta {
		return maps.Clone(payload.ddl), true
	}

	var entities map[string]DrizzleV1Entity
	switch len(parents) {
	case 0:
		if payload.hasDDL {
			entities = maps.Clone(payload.ddl)
		} else {
			entities = make(map[string]DrizzleV1Entity)
		}
	case 1:
		entities = maps.Clone(statesByNode[parents[0]].Entities)
	default:
		lcaID, ok := findNearestLCA(parents, ancestors, topoRank)
		if !ok {
			return nil, false
		}
		overrideKeys := collectDeltaOverrideKeys(payload.delta)
		merged, ok := mergeParentEntities(parents, statesByNode[lcaID].Entities, statesByNode, overrideKeys)
		if !ok {
			return nil, false
		}
		entities = merged
	}

	if payload.hasDelta {
		applyV1Delta(entities, payload.delta)
	}
	return entities, true
}

func findNearestLCA(parents []string, ancestors map[string]map[string]bool, topoRank map[string]int) (string, bool) {
	if len(parents) == 0 {
		return "", false
	}
	bestID, bestRank := "", -1
	for cand := range ancestors[parents[0]] {
		common := true
		for _, p := range parents[1:] {
			if !ancestors[p][cand] {
				common = false
				break
			}
		}
		if common && topoRank[cand] > bestRank {
			bestRank, bestID = topoRank[cand], cand
		}
	}
	return bestID, bestRank >= 0
}

func mergeParentEntities(
	parents []string,
	base map[string]DrizzleV1Entity,
	statesByNode map[string]RebuiltV1Snapshot,
	overrideKeys map[string]bool,
) (map[string]DrizzleV1Entity, bool) {
	allKeys := collectUnionEntityKeys(parents, base, statesByNode)
	merged := make(map[string]DrizzleV1Entity, len(allKeys))
	for _, key := range allKeys {
		baseEnt, inBase := base[key]
		var chosen *parentEntityOutcome
		for _, p := range parents {
			pEnt, inP := statesByNode[p].Entities[key]
			if (!inBase && !inP) || (inBase && inP && bytes.Equal(baseEnt.Raw, pEnt.Raw)) {
				continue
			}
			cur := parentEntityOutcome{deleted: !inP, entity: pEnt}
			if chosen == nil {
				chosen = &cur
				continue
			}
			if chosen.deleted != cur.deleted || (!cur.deleted && !bytes.Equal(chosen.entity.Raw, cur.entity.Raw)) {
				if !overrideKeys[key] {
					return nil, false
				}
				chosen = nil
				break
			}
		}
		if chosen != nil {
			if !chosen.deleted {
				merged[key] = chosen.entity
			}
		} else if inBase && !overrideKeys[key] {
			merged[key] = baseEnt
		}
	}
	return merged, true
}

func collectUnionEntityKeys(parents []string, base map[string]DrizzleV1Entity, statesByNode map[string]RebuiltV1Snapshot) []string {
	keySet := make(map[string]bool, len(base))
	for k := range base {
		keySet[k] = true
	}
	for _, p := range parents {
		for k := range statesByNode[p].Entities {
			keySet[k] = true
		}
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func collectDeltaOverrideKeys(delta DrizzleV1Delta) map[string]bool {
	overrides := make(map[string]bool, len(delta.Upserts)+len(delta.Removes)+2*len(delta.Renames))
	for _, u := range delta.Upserts {
		overrides[u.Key] = true
	}
	for _, r := range delta.Removes {
		overrides[r] = true
	}
	for _, ren := range delta.Renames {
		overrides[ren.From] = true
		overrides[ren.To] = true
	}
	return overrides
}

func applyV1Delta(entities map[string]DrizzleV1Entity, delta DrizzleV1Delta) {
	for _, ren := range delta.Renames {
		if ent, ok := entities[ren.From]; ok {
			delete(entities, ren.From)
			entities[ren.To] = applyEntityKeyRename(ent, ren.To)
		}
	}
	for _, rem := range delta.Removes {
		delete(entities, rem)
	}
	for _, up := range delta.Upserts {
		entities[up.Key] = up
	}
}

func resolveSingleHeadV1(
	ordered []domain.MigrationArtifact,
	hasChild map[string]bool,
	statesByNode map[string]RebuiltV1Snapshot,
) (RebuiltV1Snapshot, bool) {
	var leaves []string
	for _, n := range ordered {
		if !hasChild[n.ID] {
			leaves = append(leaves, n.ID)
		}
	}
	if len(leaves) != 1 {
		return RebuiltV1Snapshot{}, false
	}
	return statesByNode[leaves[0]], true
}
