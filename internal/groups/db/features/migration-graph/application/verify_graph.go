package application

import (
	"context"
	"errors"
	"path"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

const defaultMigrationsDir = "drizzle"

// VerifyMigrationGraph là use case điều phối kiểm tra toàn đồ thị, bất biến lịch sử và tách tập quét DDL.
type VerifyMigrationGraph struct {
	repo MigrationRepoPort
}

// NewVerifyMigrationGraph khởi tạo use case VerifyMigrationGraph với cổng MigrationRepoPort.
func NewVerifyMigrationGraph(repo MigrationRepoPort) *VerifyMigrationGraph {
	return &VerifyMigrationGraph{repo: repo}
}

// Execute kiểm tra toàn vẹn đồ thị migration, bất biến lịch sử baseline và tính tập tệp quét DDL độc lập.
func (uc *VerifyMigrationGraph) Execute(ctx context.Context, in VerifyGraphInput) VerifyGraphOutput {
	out := VerifyGraphOutput{
		HistoryViolations:     []domain.HistoryViolation{},
		DDLScanTargets:        []string{},
		OutOfBandTargets:      []string{},
		IncompleteDiagnostics: []MetadataDiagnostic{},
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		addIncomplete(&out, MetadataDiagnostic{Kind: ReasonContextCanceled})
		return out
	}
	if uc == nil || uc.repo == nil {
		addIncomplete(&out, MetadataDiagnostic{Kind: ReasonRepositoryReadFailed})
		return out
	}

	migrationsDir := normalizeRepoDir(in.MigrationsDir, defaultMigrationsDir)
	outOfBandDir := normalizeRepoDir(in.OutOfBandDir, "")
	profileHint := in.ORMProfile
	if profileHint == "" {
		profileHint = domain.ProfileAuto
	}

	cur, curOK := uc.loadCurrentState(ctx, migrationsDir, profileHint, &out)
	base, baseOK := uc.loadBaselineState(ctx, in.BaseRef, migrationsDir, profileHint, &out)
	outOfBandSQL := uc.loadOutOfBandState(ctx, outOfBandDir, &out)

	out.MigrationDirExists = cur.Exists
	if curOK && !cur.Exists && (!baseOK || !base.Exists) {
		out.ResolvedProfile = resolveProfile(in.ORMProfile, "")
		out.GraphResult = domain.GraphVerifyResult{
			Valid:      true,
			Profile:    out.ResolvedProfile,
			Ordered:    []domain.MigrationArtifact{},
			Violations: []domain.GraphViolation{},
		}
		out.OutOfBandTargets = selectOutOfBandTargets(in, base, cur, outOfBandSQL)
		return out
	}

	if curOK && cur.Exists && cur.UnsupportedMetadata == nil {
		verifyCurrentGraph(in.ORMProfile, cur, &out)
	}
	if in.BaseRef != "" && baseOK && base.Exists && base.UnsupportedMetadata == nil {
		out.HistoryViolations = verifyHistoryAgainstBaseline(in, base, cur)
	}
	if curOK && cur.Exists {
		out.DDLScanTargets = selectDDLScanTargets(in, base, cur, out.GraphResult)
	}
	out.OutOfBandTargets = selectOutOfBandTargets(in, base, cur, outOfBandSQL)
	return out
}

func (uc *VerifyMigrationGraph) loadCurrentState(
	ctx context.Context,
	migrationsDir string,
	profileHint domain.ORMProfile,
	out *VerifyGraphOutput,
) (SnapshotLoadResult, bool) {
	res, err := uc.repo.LoadCurrent(ctx, migrationsDir, profileHint)
	if err != nil {
		addIncomplete(out, classifyPortError(err, migrationsDir))
		return SnapshotLoadResult{}, false
	}
	if res.UnsupportedMetadata != nil {
		addIncomplete(out, *res.UnsupportedMetadata)
	}
	return res, true
}

func (uc *VerifyMigrationGraph) loadBaselineState(
	ctx context.Context,
	baseRef, migrationsDir string,
	profileHint domain.ORMProfile,
	out *VerifyGraphOutput,
) (SnapshotLoadResult, bool) {
	if strings.TrimSpace(baseRef) == "" {
		return SnapshotLoadResult{}, false
	}
	res, err := uc.repo.LoadBaseline(ctx, baseRef, migrationsDir, profileHint)
	if err != nil {
		addIncomplete(out, classifyPortError(err, migrationsDir))
		return SnapshotLoadResult{}, false
	}
	if res.UnsupportedMetadata != nil {
		addIncomplete(out, *res.UnsupportedMetadata)
	}
	return res, true
}

func (uc *VerifyMigrationGraph) loadOutOfBandState(
	ctx context.Context,
	outOfBandDir string,
	out *VerifyGraphOutput,
) []string {
	if outOfBandDir == "" {
		return nil
	}
	files, err := uc.repo.ListOutOfBandSQL(ctx, outOfBandDir)
	if err != nil {
		addIncomplete(out, classifyPortError(err, outOfBandDir))
		return nil
	}
	return files
}

func verifyCurrentGraph(configured domain.ORMProfile, cur SnapshotLoadResult, out *VerifyGraphOutput) {
	resolved := resolveProfile(configured, cur.DetectedProfile)
	out.ResolvedProfile = resolved
	switch resolved {
	case domain.ProfileDrizzleJournalV0:
		out.GraphResult = domain.VerifyJournalV0(cur.Graph)
	case domain.ProfileDrizzleDAGV1:
		out.GraphResult = domain.VerifyDrizzleDAGV1(cur.Graph)
	case domain.ProfilePrisma, domain.ProfileFlyway, domain.ProfileRawSQL:
		out.GraphResult = domain.GraphVerifyResult{
			Valid:      true,
			Profile:    resolved,
			Ordered:    cur.Graph.Artifacts,
			Violations: []domain.GraphViolation{},
		}
	default:
		addIncomplete(out, MetadataDiagnostic{
			Kind:    ReasonUnsupportedORMProfile,
			File:    cur.JournalPath,
			Version: string(resolved),
		})
	}
}

func verifyHistoryAgainstBaseline(in VerifyGraphInput, base, cur SnapshotLoadResult) []domain.HistoryViolation {
	journalPath := base.JournalPath
	if journalPath == "" {
		journalPath = cur.JournalPath
	}
	var currentArtifacts []domain.MigrationArtifact
	if cur.Exists {
		currentArtifacts = cur.Graph.Artifacts
	}
	return domain.CheckHistoryImmutability(domain.HistoryGuardInput{
		JournalPath:          journalPath,
		Baseline:             base.Graph.Artifacts,
		Current:              currentArtifacts,
		BaselineTrackedFiles: base.TrackedFiles,
		Changes:              in.Changes,
		ApprovedFiles:        in.ApprovedFiles,
	})
}

func resolveProfile(configured, detected domain.ORMProfile) domain.ORMProfile {
	if configured != "" && configured != domain.ProfileAuto {
		return configured
	}
	if detected != "" && detected != domain.ProfileAuto {
		return detected
	}
	return domain.ProfileDrizzleJournalV0
}

func classifyPortError(err error, file string) MetadataDiagnostic {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return MetadataDiagnostic{Kind: ReasonContextCanceled, File: file}
	}
	return MetadataDiagnostic{Kind: ReasonRepositoryReadFailed, File: file}
}

func addIncomplete(out *VerifyGraphOutput, diag MetadataDiagnostic) {
	out.Incomplete = true
	out.IncompleteDiagnostics = append(out.IncompleteDiagnostics, diag)
}

func normalizeRepoDir(dir, fallback string) string {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return fallback
	}
	cleaned := path.Clean(strings.ReplaceAll(trimmed, "\\", "/"))
	if cleaned == "." {
		return fallback
	}
	return cleaned
}
