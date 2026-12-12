package domain

import (
	"fmt"
	"slices"
	"strings"
)

// VerifyJournalV0 kiểm tra toàn vẹn đồ thị migration theo hồ sơ drizzle-journal-v0 (SPEC-007 / BR-019 / TC-016).
func VerifyJournalV0(graph MigrationGraph) GraphVerifyResult {
	if len(graph.Artifacts) == 0 && len(graph.OrphanFiles) == 0 {
		return GraphVerifyResult{
			Valid:      true,
			Profile:    ProfileDrizzleJournalV0,
			Ordered:    []MigrationArtifact{},
			Violations: []GraphViolation{},
		}
	}

	inJournal, violations := partitionOrphansV0(graph)
	violations = append(violations, validateJournalEntriesV0(inJournal)...)
	nodes, byID, nodeViolations := collectSnapshotNodesV0(inJournal)
	violations = append(violations, nodeViolations...)

	ordered, topoViolations := validateV0Topology(nodes, byID)
	violations = append(violations, topoViolations...)

	if len(violations) == 0 {
		violations = append(violations, validateIdxOrderMatchesChain(ordered, len(inJournal))...)
	}

	SortViolations(violations)
	if len(violations) > 0 {
		return GraphVerifyResult{
			Valid:      false,
			Profile:    ProfileDrizzleJournalV0,
			Ordered:    []MigrationArtifact{},
			Violations: violations,
		}
	}
	return GraphVerifyResult{
		Valid:      true,
		Profile:    ProfileDrizzleJournalV0,
		Ordered:    ordered,
		Violations: []GraphViolation{},
	}
}

func partitionOrphansV0(graph MigrationGraph) ([]MigrationArtifact, []GraphViolation) {
	var violations []GraphViolation
	orphans := slices.Clone(graph.OrphanFiles)
	slices.Sort(orphans)
	for _, f := range orphans {
		trimmed := strings.TrimSpace(f)
		if trimmed == "" {
			continue
		}
		violations = append(violations, GraphViolation{
			Kind:         ViolationOrphanArtifact,
			ArtifactFile: trimmed,
			Detail:       "tệp migration/snapshot tồn tại ngoài _journal.json",
		})
	}

	inJournal := make([]MigrationArtifact, 0, len(graph.Artifacts))
	for _, a := range graph.Artifacts {
		if !a.InJournal {
			violations = append(violations, GraphViolation{
				Kind:         ViolationOrphanArtifact,
				ArtifactFile: artifactDisplayFile(a),
				ArtifactID:   strings.TrimSpace(a.ID),
				Tag:          strings.TrimSpace(a.Tag),
				Detail:       "nút migration không được khai báo trong _journal.json",
			})
			continue
		}
		inJournal = append(inJournal, a)
	}
	return inJournal, violations
}

func validateJournalEntriesV0(entries []MigrationArtifact) []GraphViolation {
	var violations []GraphViolation
	seenIdx := make(map[int]string, len(entries))
	seenTag := make(map[string]bool, len(entries))

	for _, a := range entries {
		violations = append(violations, validateSingleJournalEntryV0(a, seenIdx, seenTag)...)
	}
	for expected := range len(entries) {
		if _, ok := seenIdx[expected]; !ok {
			violations = append(violations, GraphViolation{
				Kind:   ViolationNonContiguousIdx,
				Detail: fmt.Sprintf("đứt chuỗi idx trong _journal.json: thiếu idx=%d", expected),
			})
		}
	}
	return violations
}

func validateSingleJournalEntryV0(a MigrationArtifact, seenIdx map[int]string, seenTag map[string]bool) []GraphViolation {
	var violations []GraphViolation
	tag := strings.TrimSpace(a.Tag)
	file := artifactDisplayFile(a)

	if tag == "" {
		violations = append(violations, GraphViolation{
			Kind: ViolationMissingTag, ArtifactFile: file, ArtifactID: a.ID,
			Detail: fmt.Sprintf("mục idx=%d thiếu giá trị tag trong _journal.json", a.Idx),
		})
	} else if seenTag[tag] {
		violations = append(violations, GraphViolation{
			Kind: ViolationDuplicateTag, ArtifactFile: file, ArtifactID: a.ID, Tag: tag,
			Detail: fmt.Sprintf("trùng tag %q trong _journal.json", tag),
		})
	} else {
		seenTag[tag] = true
	}

	if a.Idx < 0 {
		violations = append(violations, GraphViolation{
			Kind: ViolationNonContiguousIdx, ArtifactFile: file, ArtifactID: a.ID, Tag: tag,
			Detail: fmt.Sprintf("chỉ số idx=%d âm không hợp lệ trong _journal.json", a.Idx),
		})
	} else if prevTag, dup := seenIdx[a.Idx]; dup {
		violations = append(violations, GraphViolation{
			Kind: ViolationDuplicateIdx, ArtifactFile: file, ArtifactID: a.ID, Tag: tag,
			Detail: fmt.Sprintf("trùng chỉ số idx=%d với mục %q", a.Idx, prevTag),
		})
	} else {
		seenIdx[a.Idx] = tag
	}

	if !a.HasSQL {
		violations = append(violations, GraphViolation{
			Kind: ViolationMissingSQL, ArtifactFile: a.SQLPath, ArtifactID: a.ID, Tag: tag,
			Detail: fmt.Sprintf("thiếu tệp SQL tương ứng cho mục %q", tag),
		})
	}
	if !a.HasSnapshot {
		violations = append(violations, GraphViolation{
			Kind: ViolationMissingSnapshot, ArtifactFile: a.SnapshotPath, ArtifactID: a.ID, Tag: tag,
			Detail: fmt.Sprintf("thiếu tệp snapshot JSON tương ứng cho mục %q", tag),
		})
	}
	return violations
}

func collectSnapshotNodesV0(entries []MigrationArtifact) ([]MigrationArtifact, map[string]MigrationArtifact, []GraphViolation) {
	var violations []GraphViolation
	nodes := make([]MigrationArtifact, 0, len(entries))
	byID := make(map[string]MigrationArtifact, len(entries))

	for _, a := range entries {
		if !a.HasSnapshot {
			continue
		}
		id := strings.TrimSpace(a.ID)
		if id == "" {
			violations = append(violations, GraphViolation{
				Kind: ViolationMissingNodeID, ArtifactFile: artifactDisplayFile(a), Tag: a.Tag,
				Detail: fmt.Sprintf("snapshot của mục %q thiếu định danh id", a.Tag),
			})
			continue
		}
		if prev, dup := byID[id]; dup {
			violations = append(violations, GraphViolation{
				Kind: ViolationDuplicateNodeID, ArtifactFile: artifactDisplayFile(a), ArtifactID: id, Tag: a.Tag,
				RelatedIDs: []string{prev.Tag, a.Tag},
				Detail:     fmt.Sprintf("trùng id snapshot %q giữa %q và %q", id, prev.Tag, a.Tag),
			})
			continue
		}
		a.ID = id
		byID[id] = a
		nodes = append(nodes, a)
	}
	return nodes, byID, violations
}
