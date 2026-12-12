package infrastructure

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

// DrizzleV1Entity biểu diễn một thực thể lược đồ đã chuẩn hóa từ snapshot Drizzle v1.
type DrizzleV1Entity struct {
	Key        string
	EntityType string
	Schema     string
	Table      string
	Name       string
	Raw        json.RawMessage
}

// DrizzleV1Rename mô tả phép đổi khóa thực thể trong bản chụp chênh lệch Drizzle v1.
type DrizzleV1Rename struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// DrizzleV1Delta mô tả tập thay đổi chênh lệch (upserts, removes, renames) của một bước migration v1.
type DrizzleV1Delta struct {
	Upserts []DrizzleV1Entity
	Removes []string
	Renames []DrizzleV1Rename
}

// RebuiltV1Snapshot lưu trạng thái thực thể lược đồ đã tái dựng tại một nút migration cụ thể.
type RebuiltV1Snapshot struct {
	NodeID      string
	Tag         string
	Entities    map[string]DrizzleV1Entity
	OrderedKeys []string
}

// RebuiltV1Result tổng hợp kết quả kiểm tra đồ thị và trạng thái lược đồ đã tái dựng cho hồ sơ drizzle-dag-v1.
type RebuiltV1Result struct {
	GraphResult        domain.GraphVerifyResult
	StatesByNode       map[string]RebuiltV1Snapshot
	ParentStatesByNode map[string]RebuiltV1Snapshot
	HeadState          RebuiltV1Snapshot
	HasSingleHead      bool
	Unsupported        *application.MetadataDiagnostic
}

type v1DirEntry struct {
	snapPath string
	sqlPath  string
}

// LoadDAGV1Artifacts nạp tạo phẩm thư mục con drizzle-dag-v1 từ treeReader kèm map JSON snapshot thô.
func LoadDAGV1Artifacts(
	ctx context.Context,
	reader treeReader,
	migDir string,
	migFiles []string,
) (domain.MigrationGraph, map[string][]byte, *application.MetadataDiagnostic, error) {
	dirs, orphans := classifyV1MigFiles(migDir, migFiles)
	subdirs := make([]string, 0, len(dirs))
	for name := range dirs {
		subdirs = append(subdirs, name)
	}
	slices.Sort(subdirs)

	artifacts := make([]domain.MigrationArtifact, 0, len(subdirs))
	rawSnapshots := make(map[string][]byte, len(subdirs))
	for idx, subdir := range subdirs {
		art, rawSnap, diag, err := loadSingleV1Dir(ctx, reader, migDir, subdir, idx, dirs[subdir])
		if err != nil {
			return domain.MigrationGraph{}, nil, nil, err
		}
		if diag != nil {
			return domain.MigrationGraph{Profile: domain.ProfileDrizzleDAGV1}, nil, diag, nil
		}
		if art.ID != "" && len(rawSnap) > 0 {
			if _, exists := rawSnapshots[art.ID]; !exists {
				rawSnapshots[art.ID] = rawSnap
			}
		}
		artifacts = append(artifacts, art)
	}

	slices.Sort(orphans)
	return domain.MigrationGraph{
		Profile:     domain.ProfileDrizzleDAGV1,
		Artifacts:   artifacts,
		OrphanFiles: orphans,
	}, rawSnapshots, nil, nil
}

func classifyV1MigFiles(migDir string, migFiles []string) (map[string]*v1DirEntry, []string) {
	prefix := strings.TrimRight(migDir, "/") + "/"
	dirs := make(map[string]*v1DirEntry)
	var orphans []string
	for _, f := range migFiles {
		rel, ok := strings.CutPrefix(f, prefix)
		if !ok {
			continue
		}
		parts := strings.Split(rel, "/")
		if len(parts) != 2 || parts[0] == "" || parts[0] == "meta" {
			orphans = append(orphans, f)
			continue
		}
		subdir, name := parts[0], parts[1]
		if name != "snapshot.json" && name != "migration.sql" {
			orphans = append(orphans, f)
			continue
		}
		entry, ok := dirs[subdir]
		if !ok {
			entry = &v1DirEntry{}
			dirs[subdir] = entry
		}
		if name == "snapshot.json" {
			entry.snapPath = f
		} else {
			entry.sqlPath = f
		}
	}
	return dirs, orphans
}

func loadSingleV1Dir(
	ctx context.Context,
	reader treeReader,
	migDir, subdir string,
	idx int,
	entry *v1DirEntry,
) (domain.MigrationArtifact, []byte, *application.MetadataDiagnostic, error) {
	base := strings.TrimRight(migDir, "/") + "/" + subdir
	art := domain.MigrationArtifact{
		Idx:          idx,
		Tag:          subdir,
		SQLPath:      base + "/migration.sql",
		SnapshotPath: base + "/snapshot.json",
	}
	if entry.sqlPath != "" {
		rawSQL, err := reader.ReadFile(ctx, entry.sqlPath)
		if err != nil {
			return domain.MigrationArtifact{}, nil, nil, err
		}
		art.HasSQL = true
		art.SQLPath = entry.sqlPath
		art.SQLContentHash = hashNormalizedContent(rawSQL)
	}
	var rawSnap []byte
	if entry.snapPath != "" {
		snap, raw, diag, err := readAndValidateSnapshot(ctx, reader, entry.snapPath, true)
		if err != nil || diag != nil {
			return domain.MigrationArtifact{}, nil, diag, err
		}
		art.HasSnapshot = true
		art.SnapshotPath = entry.snapPath
		art.SnapshotContentHash = hashNormalizedContent(raw)
		art.SnapshotVersion = snap.Version
		art.ID = strings.TrimSpace(snap.ID)
		art.PrevIDs = extractV1PrevIDs(snap)
		rawSnap = raw
	}
	return art, rawSnap, nil, nil
}

func extractV1PrevIDs(snap drizzleSnapshotJSON) []string {
	if snap.PrevIDs != nil {
		return snap.PrevIDs
	}
	if snap.PrevID != "" {
		return []string{snap.PrevID}
	}
	return nil
}

func realV1ParentIDs(prevIDs []string) []string {
	var out []string
	for _, raw := range prevIDs {
		if p := strings.TrimSpace(raw); p != "" && p != domain.ZeroPrevID {
			out = append(out, p)
		}
	}
	return out
}

func buildRebuiltSnapshot(nodeID, tag string, entities map[string]DrizzleV1Entity) RebuiltV1Snapshot {
	keys := make([]string, 0, len(entities))
	for k := range entities {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return RebuiltV1Snapshot{NodeID: nodeID, Tag: tag, Entities: entities, OrderedKeys: keys}
}

func resolveSingleHeadV1(ordered []domain.MigrationArtifact, hasChild map[string]bool, statesByNode map[string]RebuiltV1Snapshot) (RebuiltV1Snapshot, bool) {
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
