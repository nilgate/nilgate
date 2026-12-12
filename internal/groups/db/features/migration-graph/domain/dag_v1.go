package domain

import (
	"fmt"
	"slices"
	"strings"
)

type dagTopologyState struct {
	nodes            []MigrationArtifact
	byID             map[string]MigrationArtifact
	childrenByParent map[string][]string
	missingParentSet map[string]bool
	roots            []string
}

// VerifyDrizzleDAGV1 kiểm tra toàn vẹn đồ thị migration đa cha theo hồ sơ drizzle-dag-v1 (SPEC-007 / BR-019 / TC-017).
func VerifyDrizzleDAGV1(graph MigrationGraph) GraphVerifyResult {
	if len(graph.Artifacts) == 0 && len(graph.OrphanFiles) == 0 {
		return GraphVerifyResult{Valid: true, Profile: ProfileDrizzleDAGV1}
	}

	violations := collectDAGOrphansV1(graph.OrphanFiles)
	nodes, byID, nodeViolations := collectDAGNodesV1(graph.Artifacts)
	violations = append(violations, nodeViolations...)

	ordered, topoViolations := validateDAGTopologyV1(nodes, byID)
	violations = append(violations, topoViolations...)

	SortViolations(violations)
	if len(violations) > 0 {
		return GraphVerifyResult{Valid: false, Profile: ProfileDrizzleDAGV1, Violations: violations}
	}
	return GraphVerifyResult{Valid: true, Profile: ProfileDrizzleDAGV1, Ordered: ordered}
}

func collectDAGOrphansV1(orphanFiles []string) []GraphViolation {
	var violations []GraphViolation
	orphans := slices.Clone(orphanFiles)
	slices.Sort(orphans)
	for _, f := range orphans {
		if trimmed := strings.TrimSpace(f); trimmed != "" {
			violations = append(violations, GraphViolation{
				Kind: ViolationOrphanArtifact, ArtifactFile: trimmed,
				Detail: "tệp migration/snapshot mồ côi nằm ngoài cấu trúc drizzle-dag-v1",
			})
		}
	}
	return violations
}

func collectDAGNodesV1(artifacts []MigrationArtifact) ([]MigrationArtifact, map[string]MigrationArtifact, []GraphViolation) {
	var violations []GraphViolation
	seenTag := make(map[string]bool, len(artifacts))
	nodes := make([]MigrationArtifact, 0, len(artifacts))
	byID := make(map[string]MigrationArtifact, len(artifacts))

	for _, a := range artifacts {
		id, displayTag, file := strings.TrimSpace(a.ID), dagDisplayTag(a), artifactDisplayFile(a)
		violations = append(violations, validateDAGArtifactMetaV1(a, id, displayTag, file, seenTag)...)

		if id == "" {
			violations = append(violations, GraphViolation{
				Kind: ViolationMissingNodeID, ArtifactFile: file, Tag: displayTag,
				Detail: fmt.Sprintf("snapshot của nút %q thiếu định danh id", displayTag),
			})
			continue
		}
		if prev, dup := byID[id]; dup {
			related := []string{dagDisplayTag(prev), displayTag}
			slices.Sort(related)
			violations = append(violations, GraphViolation{
				Kind: ViolationDuplicateNodeID, ArtifactFile: file, ArtifactID: id, Tag: displayTag,
				RelatedIDs: related, Detail: fmt.Sprintf("trùng id snapshot %q giữa %q và %q", id, related[0], related[1]),
			})
			continue
		}
		a.ID = id
		byID[id] = a
		nodes = append(nodes, a)
	}
	return nodes, byID, violations
}

func validateDAGArtifactMetaV1(a MigrationArtifact, id, displayTag, file string, seenTag map[string]bool) []GraphViolation {
	var violations []GraphViolation
	if tag := strings.TrimSpace(a.Tag); tag != "" {
		if seenTag[tag] {
			violations = append(violations, GraphViolation{
				Kind: ViolationDuplicateTag, ArtifactFile: file, ArtifactID: id, Tag: tag,
				Detail: fmt.Sprintf("trùng tag %q trong đồ thị drizzle-dag-v1", tag),
			})
		} else {
			seenTag[tag] = true
		}
	}
	if !a.HasSQL {
		violations = append(violations, GraphViolation{
			Kind: ViolationMissingSQL, ArtifactFile: firstNonEmpty(a.SQLPath, file), ArtifactID: id, Tag: displayTag,
			Detail: fmt.Sprintf("thiếu tệp SQL tương ứng cho nút %q", displayTag),
		})
	}
	if !a.HasSnapshot {
		violations = append(violations, GraphViolation{
			Kind: ViolationMissingSnapshot, ArtifactFile: firstNonEmpty(a.SnapshotPath, file), ArtifactID: id, Tag: displayTag,
			Detail: fmt.Sprintf("thiếu tệp snapshot JSON tương ứng cho nút %q", displayTag),
		})
	}
	return violations
}

func validateDAGTopologyV1(nodes []MigrationArtifact, byID map[string]MigrationArtifact) ([]MigrationArtifact, []GraphViolation) {
	if len(nodes) == 0 {
		return nil, nil
	}
	st := &dagTopologyState{
		nodes:            nodes,
		byID:             byID,
		childrenByParent: make(map[string][]string, len(nodes)),
		missingParentSet: make(map[string]bool),
	}
	var violations []GraphViolation
	for _, a := range nodes {
		violations = append(violations, st.inspectNodeParents(a)...)
	}
	ordered, cycleIDs := DetectCycleKahn(nodes)
	violations = append(violations, st.validateRootsCyclesReachability(cycleIDs)...)
	return ordered, violations
}

func (st *dagTopologyState) inspectNodeParents(a MigrationArtifact) []GraphViolation {
	file, displayTag := artifactDisplayFile(a), dagDisplayTag(a)
	if a.PrevIDs == nil {
		st.missingParentSet[a.ID] = true
		return []GraphViolation{{
			Kind: ViolationMissingParent, ArtifactFile: file, ArtifactID: a.ID, Tag: displayTag,
			Detail: "thiếu trường prevIds trong snapshot drizzle-dag-v1",
		}}
	}
	if len(a.PrevIDs) == 0 || (len(a.PrevIDs) == 1 && strings.TrimSpace(a.PrevIDs[0]) == ZeroPrevID) {
		st.roots = append(st.roots, a.ID)
		return nil
	}

	seen := make(map[string]bool, len(a.PrevIDs))
	var hasEmpty, hasZero bool
	var dupParents, missingParents []string
	for _, rawParent := range a.PrevIDs {
		p := strings.TrimSpace(rawParent)
		switch {
		case p == "":
			hasEmpty = true
		case seen[p]:
			dupParents = append(dupParents, p)
		case p == ZeroPrevID:
			seen[p], hasZero = true, true
		default:
			seen[p] = true
			if _, ok := st.byID[p]; !ok {
				missingParents = append(missingParents, p)
			} else {
				st.childrenByParent[p] = append(st.childrenByParent[p], a.ID)
			}
		}
	}
	violations := buildDAGParentViolationsV1(a.ID, file, displayTag, hasEmpty, hasZero, dupParents, missingParents)
	if len(violations) > 0 {
		st.missingParentSet[a.ID] = true
	}
	return violations
}

func buildDAGParentViolationsV1(id, file, displayTag string, hasEmpty, hasZero bool, dupParents, missingParents []string) []GraphViolation {
	var violations []GraphViolation
	add := func(related []string, detail string) {
		violations = append(violations, GraphViolation{
			Kind: ViolationMissingParent, ArtifactFile: file, ArtifactID: id, Tag: displayTag,
			RelatedIDs: related, Detail: detail,
		})
	}
	if hasEmpty {
		add(nil, "mảng prevIds chứa phần tử rỗng không hợp lệ")
	}
	if hasZero {
		add([]string{ZeroPrevID}, "không được trộn ZeroPrevID cùng nút cha khác trong prevIds")
	}
	if len(dupParents) > 0 {
		slices.Sort(dupParents)
		add(slices.Compact(dupParents), "mảng prevIds chứa phần tử cha trùng lặp")
	}
	if len(missingParents) > 0 {
		slices.Sort(missingParents)
		add(missingParents, fmt.Sprintf("không tìm thấy nút cha prevIds=%v trong đồ thị", missingParents))
	}
	return violations
}

func (st *dagTopologyState) validateRootsCyclesReachability(cycleIDs []string) []GraphViolation {
	var violations []GraphViolation
	cycleSet := make(map[string]bool, len(cycleIDs))
	if len(cycleIDs) > 0 {
		for _, id := range cycleIDs {
			cycleSet[id] = true
		}
		first := st.byID[cycleIDs[0]]
		violations = append(violations, GraphViolation{
			Kind: ViolationCycle, ArtifactFile: artifactDisplayFile(first), ArtifactID: cycleIDs[0], Tag: dagDisplayTag(first),
			RelatedIDs: slices.Clone(cycleIDs), Detail: fmt.Sprintf("phát hiện chu trình trên %d nút migration drizzle-dag-v1", len(cycleIDs)),
		})
	}
	if len(st.roots) == 0 {
		return append(violations, GraphViolation{Kind: ViolationMissingRoot, Detail: "không tìm thấy nút gốc hợp lệ trong đồ thị drizzle-dag-v1"})
	}
	if len(st.roots) > 1 {
		sortedRoots := slices.Clone(st.roots)
		slices.Sort(sortedRoots)
		violations = append(violations, GraphViolation{
			Kind: ViolationSplitHead, ArtifactFile: artifactDisplayFile(st.byID[sortedRoots[0]]), ArtifactID: ZeroPrevID,
			RelatedIDs: sortedRoots, Detail: fmt.Sprintf("phát hiện %d nút gốc rời rạc trong đồ thị drizzle-dag-v1", len(sortedRoots)),
		})
	}
	reachable := markReachableNodes(st.roots, st.childrenByParent)
	for _, a := range st.nodes {
		if !reachable[a.ID] && !cycleSet[a.ID] && !st.missingParentSet[a.ID] {
			violations = append(violations, GraphViolation{
				Kind: ViolationDisconnectedNode, ArtifactFile: artifactDisplayFile(a), ArtifactID: a.ID, Tag: dagDisplayTag(a),
				Detail: fmt.Sprintf("nút %q không liên thông về gốc hợp lệ", a.ID),
			})
		}
	}
	return violations
}

func dagDisplayTag(a MigrationArtifact) string {
	return firstNonEmpty(a.Tag, artifactDisplayFile(a), a.ID)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
