package infrastructure

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

type drizzleJournalJSON struct {
	Version string                    `json:"version"`
	Dialect string                    `json:"dialect"`
	Entries []drizzleJournalEntryJSON `json:"entries"`
}

type drizzleJournalEntryJSON struct {
	Idx         int    `json:"idx"`
	Version     string `json:"version"`
	When        int64  `json:"when"`
	Tag         string `json:"tag"`
	Breakpoints bool   `json:"breakpoints"`
}

func loadJournalV0(
	ctx context.Context,
	reader treeReader,
	migDir, journalPath string,
	migFiles []string,
	fileSet map[string]bool,
) (application.SnapshotLoadResult, error) {
	rawJournal, err := reader.ReadFile(ctx, journalPath)
	if err != nil {
		return application.SnapshotLoadResult{}, err
	}
	var journal drizzleJournalJSON
	if err := json.Unmarshal(rawJournal, &journal); err != nil {
		return invalidMetadataResult(application.ReasonInvalidJSON, journalPath, "", domain.ProfileDrizzleJournalV0), nil
	}

	referenced := map[string]bool{journalPath: true}
	artifacts := make([]domain.MigrationArtifact, 0, len(journal.Entries))

	for _, entry := range journal.Entries {
		if isInvalidTag(entry.Tag) {
			return invalidMetadataResult(application.ReasonInvalidJSON, journalPath, "", domain.ProfileDrizzleJournalV0), nil
		}
		art, unsupported, err := buildJournalEntryArtifact(ctx, reader, migDir, entry, fileSet, referenced)
		if err != nil {
			return application.SnapshotLoadResult{}, err
		}
		if unsupported != nil {
			return application.SnapshotLoadResult{
				Exists: true, DetectedProfile: domain.ProfileDrizzleJournalV0, JournalPath: journalPath,
				UnsupportedMetadata: unsupported,
			}, nil
		}
		artifacts = append(artifacts, art)
	}

	orphans, extraNodes, unsupported, err := collectUnreferencedV0(ctx, reader, migDir, migFiles, referenced)
	if err != nil {
		return application.SnapshotLoadResult{}, err
	}
	if unsupported != nil {
		return application.SnapshotLoadResult{
			Exists: true, DetectedProfile: domain.ProfileDrizzleJournalV0, JournalPath: journalPath,
			UnsupportedMetadata: unsupported,
		}, nil
	}
	artifacts = append(artifacts, extraNodes...)

	return application.SnapshotLoadResult{
		Exists:          true,
		DetectedProfile: domain.ProfileDrizzleJournalV0,
		JournalPath:     journalPath,
		Graph: domain.MigrationGraph{
			Profile:     domain.ProfileDrizzleJournalV0,
			Artifacts:   artifacts,
			OrphanFiles: orphans,
		},
	}, nil
}

func buildJournalEntryArtifact(
	ctx context.Context,
	reader treeReader,
	migDir string,
	entry drizzleJournalEntryJSON,
	fileSet, referenced map[string]bool,
) (domain.MigrationArtifact, *application.MetadataDiagnostic, error) {
	sqlPath := ""
	if entry.Tag != "" {
		sqlPath = migDir + "/" + entry.Tag + ".sql"
	}
	art := domain.MigrationArtifact{
		Idx:       entry.Idx,
		Tag:       entry.Tag,
		When:      entry.When,
		SQLPath:   sqlPath,
		InJournal: true,
	}
	if sqlPath != "" && fileSet[sqlPath] {
		rawSQL, err := reader.ReadFile(ctx, sqlPath)
		if err != nil {
			return domain.MigrationArtifact{}, nil, err
		}
		art.HasSQL = true
		art.SQLContentHash = hashNormalizedContent(rawSQL)
		referenced[sqlPath] = true
	}

	snapPath := resolveV0SnapshotPath(migDir, entry, fileSet)
	art.SnapshotPath = snapPath
	if snapPath != "" && fileSet[snapPath] {
		snap, rawSnap, diag, err := readAndValidateSnapshot(ctx, reader, snapPath, false)
		if err != nil || diag != nil {
			return domain.MigrationArtifact{}, diag, err
		}
		art.HasSnapshot = true
		art.SnapshotContentHash = hashNormalizedContent(rawSnap)
		art.SnapshotVersion = snap.Version
		art.ID = snap.ID
		art.PrevIDs = extractSnapshotPrevIDs(snap)
		referenced[snapPath] = true
	}
	return art, nil, nil
}

func resolveV0SnapshotPath(migDir string, entry drizzleJournalEntryJSON, fileSet map[string]bool) string {
	metaDir := migDir + "/meta/"
	if prefix, _, ok := strings.Cut(entry.Tag, "_"); ok && prefix != "" {
		candidate := metaDir + prefix + "_snapshot.json"
		if fileSet[candidate] {
			return candidate
		}
	}
	if entry.Idx >= 0 {
		fallback := fmt.Sprintf("%s%04d_snapshot.json", metaDir, entry.Idx)
		return fallback
	}
	return ""
}

func collectUnreferencedV0(
	ctx context.Context,
	reader treeReader,
	migDir string,
	migFiles []string,
	referenced map[string]bool,
) ([]string, []domain.MigrationArtifact, *application.MetadataDiagnostic, error) {
	metaPrefix := migDir + "/meta/"
	var orphans []string
	var extraNodes []domain.MigrationArtifact
	for _, f := range migFiles {
		if referenced[f] {
			continue
		}
		if strings.HasPrefix(f, metaPrefix) && strings.HasSuffix(f, "_snapshot.json") {
			snap, rawSnap, diag, err := readAndValidateSnapshot(ctx, reader, f, false)
			if err != nil || diag != nil {
				return nil, nil, diag, err
			}
			extraNodes = append(extraNodes, domain.MigrationArtifact{
				ID:                  snap.ID,
				PrevIDs:             extractSnapshotPrevIDs(snap),
				SnapshotPath:        f,
				SnapshotContentHash: hashNormalizedContent(rawSnap),
				SnapshotVersion:     snap.Version,
				HasSnapshot:         true,
				InJournal:           false,
			})
			continue
		}
		orphans = append(orphans, f)
	}
	return orphans, extraNodes, nil, nil
}
