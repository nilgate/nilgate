package infrastructure

import (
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
		curSnap, parentSnap, ok := resolveNodeSnapshotsV1(node, parents, payload, statesByNode, ancIdx)
		if !ok {
			return invalidRebuildResult(gr, node.SnapshotPath)
		}
		statesByNode[node.ID] = curSnap
		parentStatesByNode[node.ID] = parentSnap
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

func resolveNodeSnapshotsV1(node domain.MigrationArtifact, parents []string, payload parsedV1Payload, statesByNode map[string]RebuiltV1Snapshot, ancIdx *dagAncestorIndex) (RebuiltV1Snapshot, RebuiltV1Snapshot, bool) {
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
		return buildRebuiltSnapshot(node.ID, node.Tag, maps.Clone(payload.ddl)), parentSnap, true
	}
	switch len(parents) {
	case 0:
		entities := make(map[string]DrizzleV1Entity)
		if payload.hasDDL {
			entities = maps.Clone(payload.ddl)
		}
		if payload.hasDelta {
			applyV1Delta(entities, payload.delta)
		}
		return buildRebuiltSnapshot(node.ID, node.Tag, entities), parentSnap, true
	case 1:
		if !payload.hasDelta {
			return RebuiltV1Snapshot{NodeID: node.ID, Tag: node.Tag, Entities: parentSnap.Entities, OrderedKeys: parentSnap.OrderedKeys}, parentSnap, true
		}
		entities := maps.Clone(parentSnap.Entities)
		if applyV1Delta(entities, payload.delta) {
			return RebuiltV1Snapshot{NodeID: node.ID, Tag: node.Tag, Entities: entities, OrderedKeys: parentSnap.OrderedKeys}, parentSnap, true
		}
		return buildRebuiltSnapshot(node.ID, node.Tag, entities), parentSnap, true
	default:
		return resolveMultiParentSnapshotV1(node, parents, payload, statesByNode, ancIdx)
	}
}

func resolveMultiParentSnapshotV1(node domain.MigrationArtifact, parents []string, payload parsedV1Payload, statesByNode map[string]RebuiltV1Snapshot, ancIdx *dagAncestorIndex) (RebuiltV1Snapshot, RebuiltV1Snapshot, bool) {
	lcaID, ok := ancIdx.findNearestLCA(parents)
	if !ok {
		return RebuiltV1Snapshot{}, RebuiltV1Snapshot{}, false
	}
	merged, ok := mergeParentEntities(parents, statesByNode[lcaID].Entities, statesByNode, collectDeltaOverrideKeys(payload.delta))
	if !ok {
		return RebuiltV1Snapshot{}, RebuiltV1Snapshot{}, false
	}
	if !payload.hasDelta {
		snap := buildRebuiltSnapshot(node.ID, node.Tag, merged)
		return snap, snap, true
	}
	parentSnap := buildRebuiltSnapshot(node.ID, node.Tag, maps.Clone(merged))
	applyV1Delta(merged, payload.delta)
	return buildRebuiltSnapshot(node.ID, node.Tag, merged), parentSnap, true
}

func mergeParentEntities(parents []string, base map[string]DrizzleV1Entity, statesByNode map[string]RebuiltV1Snapshot, overrideKeys map[string]bool) (map[string]DrizzleV1Entity, bool) {
	keySet := collectUnionEntityKeySet(parents, base, statesByNode)
	merged := make(map[string]DrizzleV1Entity, len(keySet))
	for key := range keySet {
		baseEnt, inBase := base[key]
		var chosen *parentEntityOutcome
		for _, p := range parents {
			pEnt, inP := statesByNode[p].Entities[key]
			if (!inBase && !inP) || (inBase && inP && equalV1EntityJSON(baseEnt.Raw, pEnt.Raw)) {
				continue
			}
			cur := parentEntityOutcome{deleted: !inP, entity: pEnt}
			if chosen == nil {
				chosen = &cur
				continue
			}
			if chosen.deleted != cur.deleted || (!cur.deleted && !equalV1EntityJSON(chosen.entity.Raw, cur.entity.Raw)) {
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
