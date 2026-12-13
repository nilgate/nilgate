package infrastructure

import (
	"context"
	"slices"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

type migrationLayoutSignals struct {
	journalPath string
	hasJournal  bool
	hasV0Layout bool
	hasV1Layout bool
	firstV0Path string
	firstV1Path string
}

func detectAndLoadProfile(
	ctx context.Context,
	reader treeReader,
	cleanMig string,
	migFiles []string,
	fileSet map[string]bool,
	profileHint domain.ORMProfile,
) (application.SnapshotLoadResult, error) {
	hint, ok := normalizeORMProfileHint(profileHint)
	if !ok {
		return invalidMetadataResult(application.ReasonUnsupportedORMProfile, cleanMig, cleanShortToken(string(profileHint)), profileHint), nil
	}
	layout := inspectMigrationLayout(cleanMig, migFiles, fileSet)
	if layout.hasV0Layout && layout.hasV1Layout {
		return invalidMetadataResult(application.ReasonUnsupportedORMProfile, layout.firstV0Path, "mixed-v0-v1", domain.ProfileAuto), nil
	}
	return loadResolvedProfile(ctx, reader, cleanMig, migFiles, fileSet, hint, layout)
}

func loadResolvedProfile(
	ctx context.Context,
	reader treeReader,
	cleanMig string,
	migFiles []string,
	fileSet map[string]bool,
	hint domain.ORMProfile,
	layout migrationLayoutSignals,
) (application.SnapshotLoadResult, error) {
	switch hint {
	case domain.ProfileAuto:
		if layout.hasJournal {
			return loadJournalV0(ctx, reader, cleanMig, layout.journalPath, migFiles, fileSet)
		}
		if nonDrz, ok := detectNonDrizzleAutoProfile(cleanMig, migFiles, fileSet, layout); ok {
			return loadNonDrizzleSQLProfile(ctx, reader, cleanMig, migFiles, nonDrz)
		}
		if layout.hasV1Layout {
			return loadDAGV1Profile(ctx, reader, cleanMig, migFiles)
		}
		return loadUnreferencedV0Profile(ctx, reader, cleanMig, migFiles)
	case domain.ProfileDrizzleJournalV0:
		if layout.hasV1Layout {
			return invalidMetadataResult(application.ReasonUnsupportedORMProfile, layout.firstV1Path, string(domain.ProfileDrizzleDAGV1), domain.ProfileDrizzleJournalV0), nil
		}
		if layout.hasJournal {
			return loadJournalV0(ctx, reader, cleanMig, layout.journalPath, migFiles, fileSet)
		}
		return loadUnreferencedV0Profile(ctx, reader, cleanMig, migFiles)
	case domain.ProfilePrisma, domain.ProfileFlyway, domain.ProfileRawSQL:
		return loadNonDrizzleSQLProfile(ctx, reader, cleanMig, migFiles, hint)
	default:
		if layout.hasV0Layout {
			return invalidMetadataResult(application.ReasonUnsupportedORMProfile, layout.firstV0Path, string(domain.ProfileDrizzleJournalV0), domain.ProfileDrizzleDAGV1), nil
		}
		return loadDAGV1Profile(ctx, reader, cleanMig, migFiles)
	}
}

func normalizeORMProfileHint(raw domain.ORMProfile) (domain.ORMProfile, bool) {
	trimmed := domain.ORMProfile(strings.TrimSpace(string(raw)))
	if trimmed == "" || trimmed == domain.ProfileAuto {
		return domain.ProfileAuto, true
	}
	if trimmed == domain.ProfileDrizzleJournalV0 || trimmed == domain.ProfileDrizzleDAGV1 || domain.IsNonDrizzleSQLProfile(trimmed) {
		return trimmed, true
	}
	return trimmed, false
}

func inspectMigrationLayout(cleanMig string, migFiles []string, fileSet map[string]bool) migrationLayoutSignals {
	journalPath := cleanMig + "/meta/_journal.json"
	metaPrefix := cleanMig + "/meta/"
	hasJournal := fileSet[journalPath]

	var v0MetaSnaps []string
	for _, f := range migFiles {
		if strings.HasPrefix(f, metaPrefix) && strings.HasSuffix(f, "_snapshot.json") {
			v0MetaSnaps = append(v0MetaSnaps, f)
		}
	}
	v1Snaps := findV1SnapshotFiles(cleanMig, migFiles)
	v1DirSQLs := findV1DirSQLFiles(cleanMig, migFiles)

	firstV0 := cleanMig
	if hasJournal {
		firstV0 = journalPath
	} else if len(v0MetaSnaps) > 0 {
		firstV0 = v0MetaSnaps[0]
	}

	firstV1 := cleanMig
	if len(v1Snaps) > 0 {
		firstV1 = v1Snaps[0]
	} else if len(v1DirSQLs) > 0 {
		firstV1 = v1DirSQLs[0]
	}

	return migrationLayoutSignals{
		journalPath: journalPath,
		hasJournal:  hasJournal,
		hasV0Layout: hasJournal || len(v0MetaSnaps) > 0,
		hasV1Layout: len(v1Snaps) > 0 || len(v1DirSQLs) > 0,
		firstV0Path: firstV0,
		firstV1Path: firstV1,
	}
}

func findV1DirSQLFiles(migDir string, migFiles []string) []string {
	prefix := strings.TrimRight(migDir, "/") + "/"
	var out []string
	for _, f := range migFiles {
		rel, ok := strings.CutPrefix(f, prefix)
		if !ok {
			continue
		}
		parts := strings.Split(rel, "/")
		if len(parts) == 2 && parts[0] != "" && parts[0] != "meta" && parts[1] == "migration.sql" {
			out = append(out, f)
		}
	}
	return out
}

func loadDAGV1Profile(
	ctx context.Context,
	reader treeReader,
	cleanMig string,
	migFiles []string,
) (application.SnapshotLoadResult, error) {
	graph, _, diag, err := LoadDAGV1Artifacts(ctx, reader, cleanMig, migFiles)
	if err != nil {
		return application.SnapshotLoadResult{}, err
	}
	if diag != nil {
		return application.SnapshotLoadResult{
			Exists:              true,
			DetectedProfile:     domain.ProfileDrizzleDAGV1,
			UnsupportedMetadata: diag,
		}, nil
	}
	return application.SnapshotLoadResult{
		Exists:          true,
		DetectedProfile: domain.ProfileDrizzleDAGV1,
		Graph:           graph,
		TrackedFiles:    collectV1TrackedFiles(graph),
	}, nil
}

func loadUnreferencedV0Profile(
	ctx context.Context,
	reader treeReader,
	cleanMig string,
	migFiles []string,
) (application.SnapshotLoadResult, error) {
	orphans, extraNodes, diag, err := collectUnreferencedV0(ctx, reader, cleanMig, migFiles, map[string]bool{})
	if err != nil {
		return application.SnapshotLoadResult{}, err
	}
	if diag != nil {
		return application.SnapshotLoadResult{
			Exists:              true,
			DetectedProfile:     domain.ProfileDrizzleJournalV0,
			UnsupportedMetadata: diag,
		}, nil
	}
	return application.SnapshotLoadResult{
		Exists:          true,
		DetectedProfile: domain.ProfileDrizzleJournalV0,
		Graph: domain.MigrationGraph{
			Profile:     domain.ProfileDrizzleJournalV0,
			Artifacts:   extraNodes,
			OrphanFiles: orphans,
		},
	}, nil
}

func collectV1TrackedFiles(graph domain.MigrationGraph) []string {
	tracked := make([]string, 0, len(graph.Artifacts)*2)
	for _, art := range graph.Artifacts {
		if art.HasSQL && strings.TrimSpace(art.SQLPath) != "" {
			tracked = append(tracked, art.SQLPath)
		}
		if art.HasSnapshot && strings.TrimSpace(art.SnapshotPath) != "" {
			tracked = append(tracked, art.SnapshotPath)
		}
	}
	slices.Sort(tracked)
	return tracked
}
