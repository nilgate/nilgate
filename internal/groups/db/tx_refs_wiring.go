package db

import (
	"context"
	"encoding/json"
	"path"
	"slices"
	"strings"

	"github.com/nilgate/nilgate/internal/config"
	mgapp "github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	mgdomain "github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
	mginfra "github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/infrastructure"
	driftdomain "github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
	driftinfra "github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/infrastructure"
	txapp "github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/application"
	txdomain "github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/domain"
	txinfra "github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/infrastructure"
	txpres "github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/presentation"
)

func runTxAndRefs(
	ctx context.Context, workDir, lang string, dbPolicy config.DBPolicy,
	verifyOut mgapp.VerifyGraphOutput, graphIncomplete, hasDiffScope bool,
) txpres.MappedTxRefsResult {
	ordered := verifyOut.GraphResult.Ordered
	if graphIncomplete || !verifyOut.GraphResult.Valid || !verifyOut.MigrationDirExists || len(ordered) == 0 {
		return txpres.MappedTxRefsResult{}
	}

	targets := buildTxRefTargets(ordered, verifyOut.DDLScanTargets, verifyOut.OutOfBandTargets)
	if len(targets) == 0 {
		return txpres.MappedTxRefsResult{}
	}
	historyPaths := selectPartitionCandidateHistory(workDir, ordered, targets)
	latestSnap := loadLatestSnapshotRefModel(workDir, ordered, verifyOut.ResolvedProfile)

	adapter := txinfra.NewFSTxRefsAdapter(workDir)
	out := txapp.NewCheckTxAndReferences(adapter).Execute(ctx, txapp.CheckTxRefsInput{
		RunnerWrapsInTx:   dbPolicy.RunnerWrapsInTx,
		OutOfBandDir:      dbPolicy.OutOfBandDir,
		GroupDDLOpsByStep: !hasDiffScope,
		HistorySQLPaths:   historyPaths,
		TargetFiles:       targets,
		LatestSnapshot:    latestSnap,
	})
	return txpres.MapTxRefsOutput(lang, out)
}

func buildTxRefTargets(ordered []mgdomain.MigrationArtifact, ddlTargets, oobTargets []string) []txapp.SQLTargetSpec {
	tagBySQL := make(map[string]string, len(ordered))
	for _, art := range ordered {
		if art.SQLPath != "" {
			tagBySQL[art.SQLPath] = art.Tag
		}
	}
	targetSet := make(map[string]bool, len(ddlTargets))
	for _, p := range ddlTargets {
		targetSet[p] = true
	}
	var out []txapp.SQLTargetSpec
	for _, art := range ordered {
		if art.HasSQL && targetSet[art.SQLPath] {
			out = append(out, txapp.SQLTargetSpec{
				Path: art.SQLPath, StepTag: art.Tag, IsOutOfBand: false,
			})
			delete(targetSet, art.SQLPath)
		}
	}
	extraMain := make([]string, 0, len(targetSet))
	for p := range targetSet {
		extraMain = append(extraMain, p)
	}
	slices.Sort(extraMain)
	for _, p := range extraMain {
		out = append(out, txapp.SQLTargetSpec{Path: p, StepTag: tagBySQL[p], IsOutOfBand: false})
	}
	sortedOOB := slices.Clone(oobTargets)
	slices.Sort(sortedOOB)
	for _, oobPath := range sortedOOB {
		stepTag := ""
		if idx := findStepIndexForOOB(ordered, path.Base(oobPath), true); idx >= 0 {
			stepTag = ordered[idx].Tag
		}
		out = append(out, txapp.SQLTargetSpec{Path: oobPath, StepTag: stepTag, IsOutOfBand: true})
	}
	return out
}

func selectPartitionCandidateHistory(workDir string, ordered []mgdomain.MigrationArtifact, targets []txapp.SQLTargetSpec) []string {
	targetSet := make(map[string]bool, len(targets))
	for _, t := range targets {
		targetSet[t.Path] = true
	}
	var history []string
	for _, art := range ordered {
		if !art.HasSQL || art.SQLPath == "" || targetSet[art.SQLPath] {
			continue
		}
		raw, err := readSafeV1Snapshot(workDir, art.SQLPath)
		if err == nil && strings.Contains(strings.ToUpper(string(raw)), "PARTITION") {
			history = append(history, art.SQLPath)
		}
	}
	return history
}

func loadLatestSnapshotRefModel(workDir string, ordered []mgdomain.MigrationArtifact, profile mgdomain.ORMProfile) *txdomain.SnapshotRefModel {
	if len(ordered) == 0 {
		return nil
	}
	head := ordered[len(ordered)-1]
	if !head.HasSnapshot || head.SnapshotPath == "" {
		return nil
	}
	if profile == mgdomain.ProfileDrizzleDAGV1 {
		rawByID := make(map[string][]byte, len(ordered))
		for _, art := range ordered {
			if !art.HasSnapshot || art.SnapshotPath == "" {
				continue
			}
			raw, err := readSafeV1Snapshot(workDir, art.SnapshotPath)
			if err != nil {
				return nil
			}
			rawByID[art.ID] = raw
		}
		rebuilt := mginfra.RebuildV1States(mgdomain.MigrationGraph{
			Profile: mgdomain.ProfileDrizzleDAGV1, Artifacts: ordered,
		}, rawByID)
		if rebuilt.Unsupported != nil {
			return nil
		}
		hasPayload, _ := driftinfra.SnapshotBytesHaveSchemaPayload(rawByID[head.ID])
		if !hasPayload {
			return nil
		}
		rawEnts := extractV1EntityBytes(rebuilt.StatesByNode[head.ID])
		jsonEnts := make([]json.RawMessage, len(rawEnts))
		for i, b := range rawEnts {
			jsonEnts[i] = json.RawMessage(b)
		}
		schemaModel, err := driftinfra.MapDrizzleV1EntitiesToSchema(jsonEnts, head.SnapshotPath)
		if err != nil {
			return nil
		}
		return convertSchemaModelToRef(schemaModel)
	}
	raw, err := readSafeV1Snapshot(workDir, head.SnapshotPath)
	if err != nil {
		return nil
	}
	hasPayload, _ := driftinfra.SnapshotBytesHaveSchemaPayload(raw)
	if !hasPayload {
		return nil
	}
	schemaModel, err := driftinfra.MapDrizzleSnapshotToSchema(raw, head.SnapshotPath)
	if err != nil {
		return nil
	}
	return convertSchemaModelToRef(schemaModel)
}

func convertSchemaModelToRef(m *driftdomain.SchemaModel) *txdomain.SnapshotRefModel {
	if m == nil {
		return nil
	}
	out := &txdomain.SnapshotRefModel{Tables: make(map[string]txdomain.SnapshotTableRef, len(m.Tables))}
	for key, tbl := range m.Tables {
		cols := make([]string, 0, len(tbl.Columns))
		for _, c := range tbl.Columns {
			cols = append(cols, c.Name)
		}
		slices.Sort(cols)
		idxCols := make(map[string][]string, len(tbl.Indexes))
		for name, idx := range tbl.Indexes {
			var list []string
			for _, k := range idx.Keys {
				if k.Column != "" {
					list = append(list, k.Column)
				}
			}
			if len(list) > 0 {
				idxCols[name] = list
			}
		}
		conCols := make(map[string][]string, len(tbl.UniqueConstraints)+len(tbl.ForeignKeys)+1)
		if tbl.PrimaryKey != nil {
			conCols[tbl.PrimaryKey.Name] = slices.Clone(tbl.PrimaryKey.Columns)
		}
		for name, uq := range tbl.UniqueConstraints {
			conCols[name] = slices.Clone(uq.Columns)
		}
		for name, fk := range tbl.ForeignKeys {
			conCols[name] = slices.Clone(fk.Columns)
		}
		out.Tables[key] = txdomain.SnapshotTableRef{
			Schema: tbl.Schema, Name: tbl.Name, Columns: cols,
			IndexColumns: idxCols, ConstraintColumns: conCols,
		}
	}
	return out
}
