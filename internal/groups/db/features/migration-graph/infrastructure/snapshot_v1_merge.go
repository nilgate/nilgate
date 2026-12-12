package infrastructure

import (
	"bytes"
	"maps"
	"math/bits"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

type parentEntityOutcome struct {
	deleted bool
	entity  DrizzleV1Entity
}

type dagAncestorIndex struct {
	ordered  []domain.MigrationArtifact
	topoRank map[string]int
	words    int
	flat     []uint64
}

// RebuildV1States xác thực DAG v1 và tái dựng trạng thái lược đồ qua chuỗi gốc + chênh lệch + hợp nhất.
func RebuildV1States(graph domain.MigrationGraph, rawSnapshots map[string][]byte) RebuiltV1Result {
	gr := domain.VerifyDrizzleDAGV1(graph)
	if !gr.Valid {
		return RebuiltV1Result{GraphResult: gr}
	}
	statesByNode := make(map[string]RebuiltV1Snapshot, len(gr.Ordered))
	parentStatesByNode := make(map[string]RebuiltV1Snapshot, len(gr.Ordered))
	if len(gr.Ordered) == 0 {
		return RebuiltV1Result{GraphResult: gr, StatesByNode: statesByNode, ParentStatesByNode: parentStatesByNode}
	}

	ancIdx := newDAGAncestorIndex(gr.Ordered)
	hasChild := make(map[string]bool, len(gr.Ordered))

	for idx, node := range gr.Ordered {
		parents := realV1ParentIDs(node.PrevIDs)
		ancIdx.recordNode(idx, node.ID, parents, hasChild)

		payload, ok := parseV1SnapshotPayload(rawSnapshots[node.ID])
		if !ok {
			return invalidRebuildResult(gr, node.SnapshotPath)
		}
		entities, parentSnap, shareParentWithSelf, ok := resolveNodeEntitiesV1(node, parents, payload, statesByNode, ancIdx)
		if !ok {
			return invalidRebuildResult(gr, node.SnapshotPath)
		}
		curSnap := buildRebuiltSnapshot(node.ID, node.Tag, entities)
		statesByNode[node.ID] = curSnap
		if shareParentWithSelf {
			parentStatesByNode[node.ID] = curSnap
		} else {
			parentStatesByNode[node.ID] = parentSnap
		}
	}

	headState, hasSingleHead := resolveSingleHeadV1(gr.Ordered, hasChild, statesByNode)
	return RebuiltV1Result{
		GraphResult: gr, StatesByNode: statesByNode, ParentStatesByNode: parentStatesByNode,
		HeadState: headState, HasSingleHead: hasSingleHead,
	}
}

func invalidRebuildResult(gr domain.GraphVerifyResult, file string) RebuiltV1Result {
	return RebuiltV1Result{GraphResult: gr, Unsupported: &application.MetadataDiagnostic{Kind: application.ReasonInvalidJSON, File: file}}
}

func newDAGAncestorIndex(ordered []domain.MigrationArtifact) *dagAncestorIndex {
	n := len(ordered)
	words := (n + 63) / 64
	return &dagAncestorIndex{ordered: ordered, topoRank: make(map[string]int, n), words: words, flat: make([]uint64, n*words)}
}

func (a *dagAncestorIndex) recordNode(idx int, nodeID string, parents []string, hasChild map[string]bool) {
	a.topoRank[nodeID] = idx
	row := a.flat[idx*a.words : (idx+1)*a.words]
	row[idx/64] |= uint64(1) << (uint(idx) % 64)
	for _, p := range parents {
		hasChild[p] = true
		pRank := a.topoRank[p]
		pRow := a.flat[pRank*a.words : (pRank+1)*a.words]
		for w := range a.words {
			row[w] |= pRow[w]
		}
	}
}

func (a *dagAncestorIndex) findNearestLCA(parents []string) (string, bool) {
	if len(parents) == 0 {
		return "", false
	}
	for w := a.words - 1; w >= 0; w-- {
		common := ^uint64(0)
		for _, p := range parents {
			pRank, ok := a.topoRank[p]
			if !ok {
				return "", false
			}
			common &= a.flat[pRank*a.words+w]
		}
		if common != 0 {
			bestRank := w*64 + bits.Len64(common) - 1
			return a.ordered[bestRank].ID, true
		}
	}
	return "", false
}

func resolveNodeEntitiesV1(node domain.MigrationArtifact, parents []string, payload parsedV1Payload, statesByNode map[string]RebuiltV1Snapshot, ancIdx *dagAncestorIndex) (map[string]DrizzleV1Entity, RebuiltV1Snapshot, bool, bool) {
	var parentSnap RebuiltV1Snapshot
	if len(parents) == 1 {
		parentSnap = statesByNode[parents[0]]
	}
	if payload.hasDDL && !payload.hasDelta {
		if len(parents) >= 2 {
			if lcaID, ok := ancIdx.findNearestLCA(parents); ok {
				overrides := make(map[string]bool, len(payload.ddl))
				for k := range payload.ddl {
					overrides[k] = true
				}
				if merged, ok := mergeParentEntities(parents, statesByNode[lcaID].Entities, statesByNode, overrides); ok {
					parentSnap = buildRebuiltSnapshot(node.ID, node.Tag, merged)
				}
			}
		}
		return maps.Clone(payload.ddl), parentSnap, false, true
	}

	var entities map[string]DrizzleV1Entity
	shareParent := false
	switch len(parents) {
	case 0:
		if payload.hasDDL {
			entities = maps.Clone(payload.ddl)
		} else {
			entities = make(map[string]DrizzleV1Entity)
		}
	case 1:
		entities = maps.Clone(parentSnap.Entities)
	default:
		lcaID, ok := ancIdx.findNearestLCA(parents)
		if !ok {
			return nil, RebuiltV1Snapshot{}, false, false
		}
		merged, ok := mergeParentEntities(parents, statesByNode[lcaID].Entities, statesByNode, collectDeltaOverrideKeys(payload.delta))
		if !ok {
			return nil, RebuiltV1Snapshot{}, false, false
		}
		if payload.hasDelta {
			parentSnap = buildRebuiltSnapshot(node.ID, node.Tag, maps.Clone(merged))
		} else {
			shareParent = true
		}
		entities = merged
	}
	if payload.hasDelta {
		applyV1Delta(entities, payload.delta)
	}
	return entities, parentSnap, shareParent, true
}

func mergeParentEntities(parents []string, base map[string]DrizzleV1Entity, statesByNode map[string]RebuiltV1Snapshot, overrideKeys map[string]bool) (map[string]DrizzleV1Entity, bool) {
	keySet := collectUnionEntityKeySet(parents, base, statesByNode)
	merged := make(map[string]DrizzleV1Entity, len(keySet))
	for key := range keySet {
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

func collectUnionEntityKeySet(parents []string, base map[string]DrizzleV1Entity, statesByNode map[string]RebuiltV1Snapshot) map[string]struct{} {
	keySet := make(map[string]struct{}, len(base))
	for k := range base {
		keySet[k] = struct{}{}
	}
	for _, p := range parents {
		for k := range statesByNode[p].Entities {
			keySet[k] = struct{}{}
		}
	}
	return keySet
}

func collectDeltaOverrideKeys(delta DrizzleV1Delta) map[string]bool {
	total := len(delta.Upserts) + len(delta.Removes) + 2*len(delta.Renames)
	if total == 0 {
		return nil
	}
	overrides := make(map[string]bool, total)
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
