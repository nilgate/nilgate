// Package domain chứa mô hình miền thuần khiết và luật kiểm tra đồ thị migration (0 IO, 0 env, 0 exec).
package domain

import (
	"cmp"
	"slices"
	"strings"
)

// ORMProfile xác định hồ sơ định dạng đồ thị migration được áp dụng (SPEC-007 / BR-019).
type ORMProfile string

const (
	ProfileAuto             ORMProfile = "auto"
	ProfileDrizzleJournalV0 ORMProfile = "drizzle-journal-v0"
	ProfileDrizzleDAGV1     ORMProfile = "drizzle-dag-v1"
	ProfilePrisma           ORMProfile = "prisma"
	ProfileFlyway           ORMProfile = "flyway"
	ProfileRawSQL           ORMProfile = "raw-sql"
)

// IsNonDrizzleSQLProfile trả true khi hồ sơ là bố cục SQL phi-Drizzle (Prisma, Flyway, SQL thuần theo SPEC-011).
func IsNonDrizzleSQLProfile(p ORMProfile) bool {
	return p == ProfilePrisma || p == ProfileFlyway || p == ProfileRawSQL
}

// ZeroPrevID là mã cha gốc chuẩn của Drizzle Kit v7 cho migration đầu tiên.
const ZeroPrevID = "00000000-0000-0000-0000-000000000000"

// MigrationArtifact mô tả một nút migration thuần khiết phục vụ cả drizzle-journal-v0, history_guard và drizzle-dag-v1.
type MigrationArtifact struct {
	ID                  string
	PrevIDs             []string
	Idx                 int
	Tag                 string
	When                int64
	SQLPath             string
	SQLContentHash      string
	HasSQL              bool
	SnapshotPath        string
	SnapshotContentHash string
	SnapshotVersion     string
	HasSnapshot         bool
	InJournal           bool
}

// MigrationGraph tập hợp toàn bộ nút migration và danh sách tệp mồ côi cần kiểm tra tính toàn vẹn.
type MigrationGraph struct {
	Profile     ORMProfile
	Artifacts   []MigrationArtifact
	OrphanFiles []string
}

// ViolationKind phân loại nguyên nhân vi phạm đồ thị migration ở tầng miền (ánh xạ sang NG-DB-DRZ-001 ở presentation).
type ViolationKind string

const (
	ViolationDuplicateIdx         ViolationKind = "duplicate_idx"
	ViolationNonContiguousIdx     ViolationKind = "non_contiguous_idx"
	ViolationIdxOrderMismatch     ViolationKind = "idx_order_mismatch"
	ViolationMissingTag           ViolationKind = "missing_tag"
	ViolationDuplicateTag         ViolationKind = "duplicate_tag"
	ViolationMissingSQL           ViolationKind = "missing_sql"
	ViolationMissingSnapshot      ViolationKind = "missing_snapshot"
	ViolationMissingNodeID        ViolationKind = "missing_node_id"
	ViolationDuplicateNodeID      ViolationKind = "duplicate_node_id"
	ViolationInvalidMultiParentV0 ViolationKind = "invalid_multi_parent_v0"
	ViolationMissingParent        ViolationKind = "missing_parent"
	ViolationSplitHead            ViolationKind = "split_head"
	ViolationCycle                ViolationKind = "cycle"
	ViolationMissingRoot          ViolationKind = "missing_root"
	ViolationDisconnectedNode     ViolationKind = "disconnected_node"
	ViolationOrphanArtifact       ViolationKind = "orphan_artifact"
)

// GraphViolation lưu chi tiết vi phạm miền đã chuẩn hóa (0% literal SQL).
type GraphViolation struct {
	Kind         ViolationKind
	ArtifactFile string
	ArtifactID   string
	Tag          string
	RelatedIDs   []string
	Detail       string
}

// GraphVerifyResult là đầu ra thuần khiết của bộ kiểm tra đồ thị migration.
type GraphVerifyResult struct {
	Valid      bool
	Profile    ORMProfile
	Ordered    []MigrationArtifact
	Violations []GraphViolation
}

// DetectCycleKahn sắp xếp topo tất định bằng thuật toán Kahn O((V+E) log V) và tách tập nút kẹt chu trình.
func DetectCycleKahn(artifacts []MigrationArtifact) ([]MigrationArtifact, []string) {
	byID, inDegree, children := buildKahnAdjacency(artifacts)
	if len(byID) == 0 {
		return nil, nil
	}
	ready := make([]string, 0, len(byID))
	for id, deg := range inDegree {
		if deg == 0 {
			ready = append(ready, id)
		}
	}
	sortNodeIDs(ready, byID)

	ordered := make([]MigrationArtifact, 0, len(byID))
	for len(ready) > 0 {
		curr := ready[0]
		ready = ready[1:]
		ordered = append(ordered, byID[curr])
		added := false
		for _, child := range children[curr] {
			inDegree[child]--
			if inDegree[child] == 0 {
				ready = append(ready, child)
				added = true
			}
		}
		if added {
			sortNodeIDs(ready, byID)
		}
	}

	cycleIDs := make([]string, 0)
	for id, deg := range inDegree {
		if deg > 0 {
			cycleIDs = append(cycleIDs, id)
		}
	}
	slices.Sort(cycleIDs)
	return ordered, cycleIDs
}

func buildKahnAdjacency(artifacts []MigrationArtifact) (map[string]MigrationArtifact, map[string]int, map[string][]string) {
	byID := make(map[string]MigrationArtifact, len(artifacts))
	inDegree := make(map[string]int, len(artifacts))
	for _, a := range artifacts {
		id := strings.TrimSpace(a.ID)
		if id == "" {
			continue
		}
		if _, exists := byID[id]; !exists {
			byID[id] = a
			inDegree[id] = 0
		}
	}
	children := make(map[string][]string, len(byID))
	for id, a := range byID {
		seenParent := make(map[string]bool, len(a.PrevIDs))
		for _, rawParent := range a.PrevIDs {
			parent := strings.TrimSpace(rawParent)
			if parent == "" || parent == ZeroPrevID || seenParent[parent] {
				continue
			}
			seenParent[parent] = true
			if _, ok := byID[parent]; ok {
				inDegree[id]++
				children[parent] = append(children[parent], id)
			}
		}
	}
	return byID, inDegree, children
}

func sortNodeIDs(ids []string, byID map[string]MigrationArtifact) {
	slices.SortFunc(ids, func(a, b string) int {
		if c := cmp.Compare(byID[a].Idx, byID[b].Idx); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
}

// SortViolations sắp xếp danh sách vi phạm tất định theo mọi khóa cấu trúc phục vụ NFR-8.
func SortViolations(violations []GraphViolation) {
	for i := range violations {
		if len(violations[i].RelatedIDs) > 1 {
			slices.Sort(violations[i].RelatedIDs)
		}
	}
	slices.SortFunc(violations, func(a, b GraphViolation) int {
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ArtifactFile, b.ArtifactFile); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ArtifactID, b.ArtifactID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Tag, b.Tag); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Detail, b.Detail); c != 0 {
			return c
		}
		return cmp.Compare(strings.Join(a.RelatedIDs, ","), strings.Join(b.RelatedIDs, ","))
	})
}

func artifactDisplayFile(a MigrationArtifact) string {
	if strings.TrimSpace(a.SnapshotPath) != "" {
		return a.SnapshotPath
	}
	return a.SQLPath
}
