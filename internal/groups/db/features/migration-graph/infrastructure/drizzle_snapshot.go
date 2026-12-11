package infrastructure

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

type drizzleSnapshotJSON struct {
	ID      string   `json:"id"`
	PrevID  string   `json:"prevId"`
	PrevIDs []string `json:"prevIds"`
	Version string   `json:"version"`
	Dialect string   `json:"dialect"`
}

func loadWithoutJournal(
	ctx context.Context,
	reader treeReader,
	migDir string,
	migFiles []string,
) (application.SnapshotLoadResult, error) {
	v1Snaps := findV1SnapshotFiles(migDir, migFiles)
	if len(v1Snaps) > 0 {
		for _, snapPath := range v1Snaps {
			_, _, diag, err := readAndValidateSnapshot(ctx, reader, snapPath, true)
			if err != nil {
				return application.SnapshotLoadResult{}, err
			}
			if diag != nil {
				return application.SnapshotLoadResult{
					Exists: true, DetectedProfile: domain.ProfileDrizzleDAGV1, UnsupportedMetadata: diag,
				}, nil
			}
		}
		return application.SnapshotLoadResult{
			Exists:          true,
			DetectedProfile: domain.ProfileDrizzleDAGV1,
			Graph:           domain.MigrationGraph{Profile: domain.ProfileDrizzleDAGV1},
		}, nil
	}
	orphans, extraNodes, diag, err := collectUnreferencedV0(ctx, reader, migDir, migFiles, map[string]bool{})
	if err != nil {
		return application.SnapshotLoadResult{}, err
	}
	if diag != nil {
		return application.SnapshotLoadResult{
			Exists: true, DetectedProfile: domain.ProfileDrizzleJournalV0, UnsupportedMetadata: diag,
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

func findV1SnapshotFiles(migDir string, migFiles []string) []string {
	prefix := migDir + "/"
	var out []string
	for _, f := range migFiles {
		rel, ok := strings.CutPrefix(f, prefix)
		if !ok {
			continue
		}
		parts := strings.Split(rel, "/")
		if len(parts) == 2 && parts[0] != "meta" && parts[1] == "snapshot.json" {
			out = append(out, f)
		}
	}
	return out
}

func readAndValidateSnapshot(
	ctx context.Context,
	reader treeReader,
	snapPath string,
	allowV1 bool,
) (drizzleSnapshotJSON, []byte, *application.MetadataDiagnostic, error) {
	raw, err := reader.ReadFile(ctx, snapPath)
	if err != nil {
		return drizzleSnapshotJSON{}, nil, nil, err
	}
	var snap drizzleSnapshotJSON
	if err := json.Unmarshal(raw, &snap); err != nil {
		return drizzleSnapshotJSON{}, nil, &application.MetadataDiagnostic{
			Kind: application.ReasonInvalidJSON, File: snapPath,
		}, nil
	}
	if !isSupportedSnapshotVersion(snap.Version, allowV1) || (snap.Dialect != "" && snap.Dialect != "postgresql") {
		return drizzleSnapshotJSON{}, nil, &application.MetadataDiagnostic{
			Kind:    application.ReasonUnsupportedSnapshotVersion,
			File:    snapPath,
			Version: cleanShortToken(snap.Version),
		}, nil
	}
	return snap, raw, nil, nil
}

func isSupportedSnapshotVersion(version string, allowV1 bool) bool {
	switch strings.TrimSpace(version) {
	case "5", "6", "7":
		return true
	case "8":
		return allowV1
	default:
		return false
	}
}

func extractSnapshotPrevIDs(snap drizzleSnapshotJSON) []string {
	if len(snap.PrevIDs) > 0 {
		return snap.PrevIDs
	}
	if snap.PrevID != "" {
		return []string{snap.PrevID}
	}
	return nil
}

func hashNormalizedContent(raw []byte) string {
	normalized := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	sum := sha256.Sum256(normalized)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func cleanShortToken(raw string) string {
	var b strings.Builder
	for i := range len(raw) {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			b.WriteByte(c)
			if b.Len() >= 32 {
				break
			}
		}
	}
	return b.String()
}

func invalidMetadataResult(kind application.MetadataReasonKind, file, version string, profile domain.ORMProfile) application.SnapshotLoadResult {
	return application.SnapshotLoadResult{
		Exists:          true,
		DetectedProfile: profile,
		JournalPath:     file,
		UnsupportedMetadata: &application.MetadataDiagnostic{
			Kind:    kind,
			File:    file,
			Version: version,
		},
	}
}
