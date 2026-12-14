package application

import (
	"context"
	"fmt"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/domain"
)

// CheckTxAndReferences điều phối kiểm chứng an toàn giao dịch (NG-DB-DRZ-002) và tham chiếu tồn đọng (NG-DB-DRZ-005).
type CheckTxAndReferences struct {
	source TxRefsSourcePort
}

// NewCheckTxAndReferences khởi tạo use case CheckTxAndReferences với cổng hạ tầng tương ứng.
func NewCheckTxAndReferences(source TxRefsSourcePort) *CheckTxAndReferences {
	return &CheckTxAndReferences{source: source}
}

// Execute chạy kiểm tra giao dịch trên tệp mục tiêu và chỉ quét TypeScript khi có thay đổi DROP/RENAME ròng.
func (uc *CheckTxAndReferences) Execute(ctx context.Context, in CheckTxRefsInput) CheckTxRefsOutput {
	out := CheckTxRefsOutput{
		OutOfBandDir:       in.OutOfBandDir,
		SQLSnapshotCovered: in.LatestSnapshot != nil,
	}
	if ctx != nil && ctx.Err() != nil {
		out.Incomplete = true
		out.IncompleteReasons = append(out.IncompleteReasons, "tx-and-refs verification cancelled")
		return out
	}
	if uc.source == nil {
		out.Incomplete = true
		out.IncompleteReasons = append(out.IncompleteReasons, "tx-and-refs source port is nil")
		return out
	}

	knownPart := clonePartitionMap(in.KnownPartitionedTables)
	uc.collectHistoryPartitions(ctx, in.HistorySQLPaths, knownPart, &out)
	effectiveOps, remainingRefs := uc.processTargetFiles(ctx, in, knownPart, &out)
	out.KnownPartitionedTables = knownPart
	if len(domain.ResolveNetDestructiveChanges(effectiveOps)) == 0 {
		return out
	}

	tsOut, err := uc.source.ScanTypeScript(ctx)
	if err != nil {
		out.Incomplete = true
		out.IncompleteReasons = append(out.IncompleteReasons, "typescript static scan failed")
	} else {
		out.TSSnapshotCovered = true
		out.TSScannedFileCount = tsOut.ScannedFileCount
	}

	out.StaleRefResult = domain.EvaluateStaleReferences(domain.StaleRefEvalInput{
		DDLChanges:          effectiveOps,
		LatestSnapshot:      in.LatestSnapshot,
		RemainingSchemaRefs: remainingRefs,
		TSStaticReferences:  tsOut.StaticRefs,
		TSDynamicQueryRefs:  tsOut.DynamicRefs,
	})
	return out
}

func (uc *CheckTxAndReferences) processTargetFiles(
	ctx context.Context, in CheckTxRefsInput, knownPart map[string]bool, out *CheckTxRefsOutput,
) ([]domain.DestructiveDDLOp, []domain.RemainingRefItem) {
	var targetDDLOps []domain.DestructiveDDLOp
	opsByStep := make(map[string][]domain.DestructiveDDLOp)
	var stepOrder []string
	var remainingRefs []domain.RemainingRefItem

	for _, t := range in.TargetFiles {
		ext, pf, err := uc.source.LoadAndExtractSQL(ctx, t.Path)
		if pf != nil {
			out.Incomplete = true
			out.ParseFailures = append(out.ParseFailures, *pf)
			out.IncompleteReasons = append(out.IncompleteReasons, fmt.Sprintf("sql parse failed in %s", pf.File))
			continue
		}
		if err != nil {
			out.Incomplete = true
			out.IncompleteReasons = append(out.IncompleteReasons, fmt.Sprintf("failed to load sql %s", t.Path))
			continue
		}
		txRes := domain.EvaluateTxSafety(domain.TxMachineConfig{
			RunnerWrapsInTx: in.RunnerWrapsInTx, IsOutOfBandFile: t.IsOutOfBand, KnownPartitionedTables: knownPart,
		}, ext.TxStmts)
		for _, v := range txRes.Violations {
			out.TxViolations = append(out.TxViolations, TxFileViolation{StepTag: t.StepTag, Violation: v})
		}
		out.RunnerTxClosedNotes = append(out.RunnerTxClosedNotes, txRes.RunnerTxClosedNotes...)
		applyPartitionDelta(knownPart, ext.PartitionedTables, ext.DroppedTables)

		if len(ext.DDLOps) > 0 {
			targetDDLOps = append(targetDDLOps, ext.DDLOps...)
			stepKey := t.StepTag
			if stepKey == "" {
				stepKey = t.Path
			}
			if _, exists := opsByStep[stepKey]; !exists {
				stepOrder = append(stepOrder, stepKey)
			}
			opsByStep[stepKey] = append(opsByStep[stepKey], ext.DDLOps...)
		}
		remainingRefs = append(remainingRefs, ext.RemainingRefs...)
	}
	return resolveEffectiveOps(in.GroupDDLOpsByStep, targetDDLOps, stepOrder, opsByStep), remainingRefs
}

func (uc *CheckTxAndReferences) collectHistoryPartitions(ctx context.Context, paths []string, knownPart map[string]bool, out *CheckTxRefsOutput) {
	for _, p := range paths {
		ext, pf, err := uc.source.LoadAndExtractSQL(ctx, p)
		if pf != nil {
			out.Incomplete = true
			out.ParseFailures = append(out.ParseFailures, *pf)
			out.IncompleteReasons = append(out.IncompleteReasons, fmt.Sprintf("history sql parse failed in %s", pf.File))
			continue
		}
		if err != nil {
			out.Incomplete = true
			out.IncompleteReasons = append(out.IncompleteReasons, fmt.Sprintf("failed to load history sql %s", p))
			continue
		}
		applyPartitionDelta(knownPart, ext.PartitionedTables, ext.DroppedTables)
	}
}

func resolveEffectiveOps(groupByStep bool, allOps []domain.DestructiveDDLOp, stepOrder []string, opsByStep map[string][]domain.DestructiveDDLOp) []domain.DestructiveDDLOp {
	if !groupByStep {
		return allOps
	}
	var flattened []domain.DestructiveDDLOp
	droppedTables := make(map[string]bool)
	droppedCols := make(map[string]bool)
	for _, step := range stepOrder {
		stepOps := opsByStep[step]
		for _, nc := range domain.ResolveNetDestructiveChanges(stepOps) {
			flattened = append(flattened, netChangeToOp(nc))
			switch nc.Kind {
			case domain.NetDropTable:
				droppedTables[nc.Schema+"."+nc.OldTable] = true
			case domain.NetDropColumn:
				droppedCols[nc.Schema+"."+nc.OldTable+"."+nc.OldColumn] = true
			}
		}
		for _, op := range stepOps {
			tblKey := normOpTableKey(op.Schema, op.Table)
			if op.Kind == domain.OpCreateTable && droppedTables[tblKey] {
				flattened = append(flattened, op)
			} else if op.Kind == domain.OpAddColumn && droppedCols[tblKey+"."+strings.ToLower(strings.Trim(strings.TrimSpace(op.ColName), `"`))] {
				flattened = append(flattened, op)
			}
		}
	}
	return flattened
}

func normOpTableKey(schema, table string) string {
	s := strings.ToLower(strings.Trim(strings.TrimSpace(schema), `"`))
	if s == "" {
		s = "public"
	}
	t := strings.ToLower(strings.Trim(strings.TrimSpace(table), `"`))
	return s + "." + t
}

func netChangeToOp(nc domain.NetDestructiveChange) domain.DestructiveDDLOp {
	op := domain.DestructiveDDLOp{
		File: nc.File, Line: nc.Line, Column: nc.Column,
		Schema: nc.Schema, Table: nc.OldTable, NewTable: nc.NewTable,
		ColName: nc.OldColumn, NewColName: nc.NewColumn,
	}
	switch nc.Kind {
	case domain.NetDropTable:
		op.Kind = domain.OpDropTable
	case domain.NetRenameTable:
		op.Kind = domain.OpRenameTable
	case domain.NetDropColumn:
		op.Kind = domain.OpDropColumn
	case domain.NetRenameColumn:
		op.Kind = domain.OpRenameColumn
	}
	return op
}

func clonePartitionMap(src map[string]bool) map[string]bool {
	out := make(map[string]bool, len(src))
	for k, v := range src {
		if v {
			out[strings.ToLower(strings.TrimSpace(k))] = true
		}
	}
	return out
}

func applyPartitionDelta(known map[string]bool, added, dropped []string) {
	for _, t := range added {
		if key := strings.ToLower(strings.TrimSpace(t)); key != "" {
			known[key] = true
		}
	}
	for _, t := range dropped {
		delete(known, strings.ToLower(strings.TrimSpace(t)))
	}
}
