package infrastructure

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"slices"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

func tryLoadFallbackNonDrizzle(
	ctx context.Context, reader treeReader, cleanMig string, profileHint domain.ORMProfile, trackedOOB []string,
) (application.SnapshotLoadResult, error) {
	if (profileHint == "" || profileHint == domain.ProfileAuto) && cleanMig == "drizzle" {
		if pExists, pFiles, pErr := reader.ListDirFiles(ctx, "prisma/migrations"); pErr == nil && pExists {
			return loadNonDrizzleSQLProfile(ctx, reader, "prisma/migrations", pFiles, domain.ProfilePrisma)
		}
		if sExists, sFiles, sErr := reader.ListDirFiles(ctx, "sql"); sErr == nil && sExists && hasFlywaySQLFiles(sFiles) {
			return loadNonDrizzleSQLProfile(ctx, reader, "sql", sFiles, domain.ProfileFlyway)
		}
	}
	return application.SnapshotLoadResult{Exists: false, TrackedFiles: trackedOOB}, nil
}

func detectNonDrizzleAutoProfile(cleanMig string, migFiles []string, fileSet map[string]bool, layout migrationLayoutSignals) (domain.ORMProfile, bool) {
	if layout.hasV0Layout || len(findV1SnapshotFiles(cleanMig, migFiles)) > 0 {
		return "", false
	}
	if fileSet[cleanMig+"/migration_lock.toml"] || cleanMig == "prisma/migrations" || strings.HasSuffix(cleanMig, "/prisma/migrations") {
		return domain.ProfilePrisma, true
	}
	if hasFlywaySQLFiles(migFiles) {
		return domain.ProfileFlyway, true
	}
	if cleanMig == "sql" || strings.HasSuffix(cleanMig, "/sql") {
		return domain.ProfileRawSQL, true
	}
	return "", false
}

func hasFlywaySQLFiles(migFiles []string) bool {
	for _, f := range migFiles {
		base := path.Base(f)
		if strings.HasSuffix(strings.ToLower(base), ".sql") && len(base) > 5 && (base[0] == 'V' || base[0] == 'v') && strings.Contains(base, "__") {
			return true
		}
	}
	return false
}

func loadNonDrizzleSQLProfile(
	ctx context.Context,
	reader treeReader,
	cleanMig string,
	migFiles []string,
	profile domain.ORMProfile,
) (application.SnapshotLoadResult, error) {
	sqlPaths := filterSQLPaths(migFiles)
	slices.Sort(sqlPaths)
	artifacts := make([]domain.MigrationArtifact, 0, len(sqlPaths))
	for i, sqlRel := range sqlPaths {
		if ctx != nil && ctx.Err() != nil {
			return application.SnapshotLoadResult{}, ctx.Err()
		}
		raw, err := reader.ReadFile(ctx, sqlRel)
		if err != nil {
			return application.SnapshotLoadResult{}, err
		}
		tag := deriveNonDrizzleStepTag(cleanMig, sqlRel)
		artifacts = append(artifacts, domain.MigrationArtifact{
			ID:             sqlRel,
			Idx:            i,
			Tag:            tag,
			SQLPath:        sqlRel,
			SQLContentHash: sumSHA256Hex(raw),
			HasSQL:         true,
		})
	}
	return application.SnapshotLoadResult{
		Exists:          true,
		DetectedProfile: profile,
		TrackedFiles:    sqlPaths,
		Graph: domain.MigrationGraph{
			Profile:   profile,
			Artifacts: artifacts,
		},
	}, nil
}

func deriveNonDrizzleStepTag(cleanMig, sqlRel string) string {
	trimmed := strings.TrimPrefix(sqlRel, strings.TrimRight(cleanMig, "/")+"/")
	if dir := path.Dir(trimmed); dir != "." && dir != "" {
		return dir
	}
	return strings.TrimSuffix(path.Base(sqlRel), path.Ext(sqlRel))
}

func sumSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
