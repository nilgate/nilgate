package domain

import (
	"fmt"
	"slices"
	"strings"
)

func validateV0Topology(nodes []MigrationArtifact, byID map[string]MigrationArtifact) ([]MigrationArtifact, []GraphViolation) {
	if len(nodes) == 0 {
		return nil, nil
	}
	var violations []GraphViolation
	childrenByParent := make(map[string][]string, len(nodes))
	missingParentSet := make(map[string]bool)
	var roots []string

	for _, a := range nodes {
		if len(a.PrevIDs) > 1 {
			violations = append(violations, GraphViolation{
				Kind: ViolationInvalidMultiParentV0, ArtifactFile: artifactDisplayFile(a), ArtifactID: a.ID, Tag: a.Tag,
				RelatedIDs: slices.Clone(a.PrevIDs),
				Detail:     fmt.Sprintf("hồ sơ drizzle-journal-v0 chỉ cho phép 1 prevId, nhận %d", len(a.PrevIDs)),
			})
		}
		if len(a.PrevIDs) == 0 || strings.TrimSpace(a.PrevIDs[0]) == "" {
			missingParentSet[a.ID] = true
			violations = append(violations, GraphViolation{
				Kind: ViolationMissingParent, ArtifactFile: artifactDisplayFile(a), ArtifactID: a.ID, Tag: a.Tag,
				Detail: "thiếu giá trị prevId trong snapshot",
			})
			continue
		}
		parent := strings.TrimSpace(a.PrevIDs[0])
		childrenByParent[parent] = append(childrenByParent[parent], a.ID)
		if parent == ZeroPrevID {
			roots = append(roots, a.ID)
			continue
		}
		if _, ok := byID[parent]; !ok {
			missingParentSet[a.ID] = true
			violations = append(violations, GraphViolation{
				Kind: ViolationMissingParent, ArtifactFile: artifactDisplayFile(a), ArtifactID: a.ID, Tag: a.Tag,
				RelatedIDs: []string{parent},
				Detail:     fmt.Sprintf("không tìm thấy nút cha prevId=%q trong đồ thị", parent),
			})
		}
	}

	violations = append(violations, detectSplitHeads(childrenByParent, byID)...)
	ordered, cycleIDs := DetectCycleKahn(nodes)
	violations = append(violations, validateRootsCyclesReachability(nodes, byID, childrenByParent, roots, cycleIDs, missingParentSet)...)
	return ordered, violations
}

func detectSplitHeads(childrenByParent map[string][]string, byID map[string]MigrationArtifact) []GraphViolation {
	var violations []GraphViolation
	for parent, kids := range childrenByParent {
		if len(kids) < 2 {
			continue
		}
		sortedKids := slices.Clone(kids)
		slices.Sort(sortedKids)
		file := artifactDisplayFile(byID[sortedKids[0]])
		if parentNode, ok := byID[parent]; ok {
			file = artifactDisplayFile(parentNode)
		}
		violations = append(violations, GraphViolation{
			Kind: ViolationSplitHead, ArtifactFile: file, ArtifactID: parent, RelatedIDs: sortedKids,
			Detail: fmt.Sprintf("phát hiện rẽ nhánh split-head: %d nút cùng trỏ về prevId=%q", len(sortedKids), parent),
		})
	}
	return violations
}

func validateRootsCyclesReachability(
	nodes []MigrationArtifact,
	byID map[string]MigrationArtifact,
	childrenByParent map[string][]string,
	roots, cycleIDs []string,
	missingParentSet map[string]bool,
) []GraphViolation {
	var violations []GraphViolation
	cycleSet := make(map[string]bool, len(cycleIDs))
	if len(cycleIDs) > 0 {
		for _, id := range cycleIDs {
			cycleSet[id] = true
		}
		violations = append(violations, GraphViolation{
			Kind: ViolationCycle, ArtifactFile: artifactDisplayFile(byID[cycleIDs[0]]), ArtifactID: cycleIDs[0],
			RelatedIDs: slices.Clone(cycleIDs),
			Detail:     fmt.Sprintf("phát hiện chu trình trên %d nút migration", len(cycleIDs)),
		})
	}
	if len(roots) == 0 {
		violations = append(violations, GraphViolation{
			Kind:   ViolationMissingRoot,
			Detail: "không tìm thấy nút gốc nào có prevId bằng ZeroPrevID",
		})
		return violations
	}

	reachable := markReachableNodes(roots, childrenByParent)
	for _, a := range nodes {
		if !reachable[a.ID] && !cycleSet[a.ID] && !missingParentSet[a.ID] {
			violations = append(violations, GraphViolation{
				Kind: ViolationDisconnectedNode, ArtifactFile: artifactDisplayFile(a), ArtifactID: a.ID, Tag: a.Tag,
				Detail: fmt.Sprintf("nút %q không liên thông về gốc ZeroPrevID", a.ID),
			})
		}
	}
	return violations
}

func markReachableNodes(roots []string, childrenByParent map[string][]string) map[string]bool {
	reachable := make(map[string]bool, len(roots))
	queue := slices.Clone(roots)
	for _, r := range roots {
		reachable[r] = true
	}
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, child := range childrenByParent[curr] {
			if !reachable[child] {
				reachable[child] = true
				queue = append(queue, child)
			}
		}
	}
	return reachable
}

func validateIdxOrderMatchesChain(ordered []MigrationArtifact, expectedCount int) []GraphViolation {
	if len(ordered) != expectedCount {
		return nil
	}
	var violations []GraphViolation
	for i, a := range ordered {
		if a.Idx != i {
			violations = append(violations, GraphViolation{
				Kind: ViolationIdxOrderMismatch, ArtifactFile: artifactDisplayFile(a), ArtifactID: a.ID, Tag: a.Tag,
				Detail: fmt.Sprintf("thứ tự chuỗi prevId (vị trí %d) mâu thuẫn với idx=%d trong _journal.json", i, a.Idx),
			})
		}
	}
	return violations
}
