package db

import (
	"context"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	mgapp "github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	mgdomain "github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
	mginfra "github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/infrastructure"
	driftapp "github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/application"
	driftinfra "github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/infrastructure"
	driftpres "github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/presentation"
)

const maxV1SnapshotReadBytes int64 = 16 << 20

func runNetStateDrift(
	ctx context.Context, workDir, lang, outOfBandDir string,
	verifyOut mgapp.VerifyGraphOutput, graphIncomplete bool,
) driftpres.MappedDriftResult {
	ordered := verifyOut.GraphResult.Ordered
	if graphIncomplete || !verifyOut.GraphResult.Valid || !verifyOut.MigrationDirExists || len(ordered) == 0 ||
		mgdomain.IsNonDrizzleSQLProfile(verifyOut.ResolvedProfile) {
		return driftpres.MappedDriftResult{}
	}

	changedOOB := matchOOBFilesToSteps(ordered, verifyOut.OutOfBandTargets, true)
	selected := selectDriftStepIndices(ordered, verifyOut.DDLScanTargets, changedOOB)
	if len(selected) == 0 {
		return driftpres.MappedDriftResult{}
	}
	oobByStep := mergeStepOOBMaps(matchOOBFilesToSteps(ordered, listSafeOOBSQLFiles(workDir, outOfBandDir), false), changedOOB)

	var steps []driftapp.DriftStepSpec
	if verifyOut.ResolvedProfile == mgdomain.ProfileDrizzleDAGV1 {
		v1Steps, failOut := buildV1DriftSteps(workDir, ordered, selected, oobByStep)
		if failOut != nil {
			return driftpres.MapDriftOutput(lang, *failOut)
		}
		steps = v1Steps
	} else {
		steps = buildV0DriftSteps(ordered, selected, oobByStep)
	}

	adapter := driftinfra.NewFSDriftSourceAdapter(workDir)
	out := driftapp.NewVerifyNetStateDrift(adapter).Execute(ctx, driftapp.VerifyDriftInput{Steps: steps})
	return driftpres.MapDriftOutput(lang, out)
}

func selectDriftStepIndices(ordered []mgdomain.MigrationArtifact, ddlTargets []string, oobByStep map[int][]string) []int {
	targetSet := make(map[string]bool, len(ddlTargets))
	for _, t := range ddlTargets {
		targetSet[t] = true
	}
	var selected []int
	for i, art := range ordered {
		if art.HasSQL && (targetSet[art.SQLPath] || len(oobByStep[i]) > 0) {
			selected = append(selected, i)
		}
	}
	return selected
}

func matchOOBFilesToSteps(ordered []mgdomain.MigrationArtifact, oobTargets []string, fallbackToHead bool) map[int][]string {
	out := make(map[int][]string)
	if len(ordered) == 0 || len(oobTargets) == 0 {
		return out
	}
	sortedOOB := slices.Clone(oobTargets)
	slices.Sort(sortedOOB)
	for _, oobPath := range sortedOOB {
		idx := findStepIndexForOOB(ordered, path.Base(oobPath), fallbackToHead)
		if idx >= 0 {
			out[idx] = append(out[idx], oobPath)
		}
	}
	return out
}

func mergeStepOOBMaps(diskMap, changedMap map[int][]string) map[int][]string {
	out := make(map[int][]string, len(diskMap)+len(changedMap))
	for idx, list := range diskMap {
		out[idx] = slices.Clone(list)
	}
	for idx, list := range changedMap {
		for _, p := range list {
			if !slices.Contains(out[idx], p) {
				out[idx] = append(out[idx], p)
			}
		}
		slices.Sort(out[idx])
	}
	return out
}

func listSafeOOBSQLFiles(workDir, outOfBandDir string) []string {
	cleanDir := strings.Trim(path.Clean(strings.TrimSpace(outOfBandDir)), "/")
	if cleanDir == "" || cleanDir == "." || strings.HasPrefix(cleanDir, "..") {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(workDir, filepath.FromSlash(cleanDir)))
	if err != nil {
		return nil
	}
	var files []string
	for _, ent := range entries {
		if !ent.IsDir() && ent.Type().IsRegular() && strings.HasSuffix(strings.ToLower(ent.Name()), ".sql") {
			files = append(files, cleanDir+"/"+ent.Name())
		}
	}
	slices.Sort(files)
	return files
}

func findStepIndexForOOB(ordered []mgdomain.MigrationArtifact, baseName string, fallbackToHead bool) int {
	for i, art := range ordered {
		if art.Tag != "" && strings.HasPrefix(baseName, art.Tag) {
			return i
		}
	}
	for i, art := range ordered {
		if prefix, _, ok := strings.Cut(art.Tag, "_"); ok && prefix != "" && strings.HasPrefix(baseName, prefix+"_") {
			return i
		}
	}
	if fallbackToHead {
		return len(ordered) - 1
	}
	return -1
}

func buildV0DriftSteps(ordered []mgdomain.MigrationArtifact, selected []int, oobByStep map[int][]string) []driftapp.DriftStepSpec {
	steps := make([]driftapp.DriftStepSpec, 0, len(selected))
	for _, idx := range selected {
		art := ordered[idx]
		prevSnap := ""
		if idx > 0 {
			prevSnap = ordered[idx-1].SnapshotPath
		}
		steps = append(steps, driftapp.DriftStepSpec{
			StepTag:            art.Tag,
			MainSQLFile:        art.SQLPath,
			OutOfBandSQLFiles:  oobByStep[idx],
			PrevSnapshotPath:   prevSnap,
			TargetSnapshotPath: art.SnapshotPath,
		})
	}
	return steps
}

func buildV1DriftSteps(
	workDir string, ordered []mgdomain.MigrationArtifact, selected []int, oobByStep map[int][]string,
) ([]driftapp.DriftStepSpec, *driftapp.VerifyDriftOutput) {
	rawByID := make(map[string][]byte, len(ordered))
	for _, art := range ordered {
		if !art.HasSnapshot || art.SnapshotPath == "" {
			continue
		}
		raw, err := readSafeV1Snapshot(workDir, art.SnapshotPath)
		if err != nil {
			return nil, &driftapp.VerifyDriftOutput{
				Incomplete:       true,
				SnapshotFailures: []driftapp.SnapshotLoadFailure{{Kind: "snapshot_read_failed", File: art.SnapshotPath}},
			}
		}
		rawByID[art.ID] = raw
	}

	rebuilt := mginfra.RebuildV1States(mgdomain.MigrationGraph{
		Profile: mgdomain.ProfileDrizzleDAGV1, Artifacts: ordered,
	}, rawByID)
	if rebuilt.Unsupported != nil {
		return nil, &driftapp.VerifyDriftOutput{
			Incomplete: true,
			SnapshotFailures: []driftapp.SnapshotLoadFailure{{
				Kind: string(rebuilt.Unsupported.Kind), File: rebuilt.Unsupported.File, Token: rebuilt.Unsupported.Version,
			}},
		}
	}

	steps := make([]driftapp.DriftStepSpec, 0, len(selected))
	for _, idx := range selected {
		art := ordered[idx]
		hasPayload, _ := driftinfra.SnapshotBytesHaveSchemaPayload(rawByID[art.ID])
		steps = append(steps, driftapp.DriftStepSpec{
			StepTag:            art.Tag,
			MainSQLFile:        art.SQLPath,
			OutOfBandSQLFiles:  oobByStep[idx],
			TargetSnapshotPath: art.SnapshotPath,
			UseV1Entities:      true,
			HasV1SchemaPayload: hasPayload,
			PrevV1Entities:     extractV1EntityBytes(rebuilt.ParentStatesByNode[art.ID]),
			TargetV1Entities:   extractV1EntityBytes(rebuilt.StatesByNode[art.ID]),
		})
	}
	return steps, nil
}

func extractV1EntityBytes(snap mginfra.RebuiltV1Snapshot) [][]byte {
	if len(snap.OrderedKeys) == 0 {
		return nil
	}
	out := make([][]byte, 0, len(snap.OrderedKeys))
	for _, key := range snap.OrderedKeys {
		if ent, ok := snap.Entities[key]; ok && len(ent.Raw) > 0 {
			out = append(out, []byte(ent.Raw))
		}
	}
	return out
}

func readSafeV1Snapshot(workDir, relPath string) ([]byte, error) {
	info, err := os.Lstat(filepath.Join(workDir, filepath.FromSlash(relPath)))
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, os.ErrPermission
	}
	root, err := os.OpenRoot(workDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(relPath)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxV1SnapshotReadBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(data)) > maxV1SnapshotReadBytes {
		return nil, io.ErrShortBuffer
	}
	return data, nil
}
