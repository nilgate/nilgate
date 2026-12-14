package domain

import (
	"fmt"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/shared/partitionhint"
)

const defaultTxOutOfBandDir = "drizzle/out-of-band"

// TxFixHintContext ngữ cảnh thư mục out-of-band và ngôn ngữ để dựng safeFixHint cho NG-DB-DRZ-002.
type TxFixHintContext struct {
	OutOfBandDir           string
	StepTag                string
	Lang                   string
	RunnerTxClosedByScript bool
}

// BuildTxSafeFixHint sinh gợi ý sửa tương thích outOfBandDir và quy trình 3 bước phân vùng theo BR-021/BR-022.
func BuildTxSafeFixHint(v TxViolation, ctx TxFixHintContext) string {
	oobDir := normalizeOOBDir(ctx.OutOfBandDir)
	stepTag := normalizeStepTag(ctx.StepTag)
	isVI := strings.EqualFold(strings.TrimSpace(ctx.Lang), "vi")

	if v.Kind == TxViolationPartitionedConcurrently || (v.Kind == TxViolationCreateIndexConcurrently && v.IsPartitionedTarget) {
		return partitionhint.BuildThreeStepPartitionIndexHint(partitionhint.PartitionIndexSpec{
			Schema:       v.Schema,
			ParentTable:  v.Table,
			IndexName:    v.ObjectName,
			Columns:      v.Columns,
			IsUnique:     v.IsUnique,
			OutOfBandDir: oobDir,
			StepTag:      stepTag,
			Lang:         ctx.Lang,
		})
	}

	extra := buildTxContextAdvice(v, isVI)
	switch v.Kind {
	case TxViolationCreateIndexConcurrently:
		return buildCreateIndexOOBHint(v, oobDir, stepTag, isVI) + extra
	case TxViolationDropIndexConcurrently:
		return buildOOBMoveHint("DROP INDEX CONCURRENTLY", oobDir+"/"+stepTag+"_oob_cleanup.sql", isVI) + extra
	case TxViolationReindexConcurrently:
		return buildOOBMoveHint("REINDEX ... CONCURRENTLY", oobDir+"/"+stepTag+"_oob_maintenance.sql", isVI) + extra
	case TxViolationUnsafeAddEnumValue:
		return buildUnsafeEnumHint(v, isVI)
	default:
		return ""
	}
}

// BuildRunnerTxClosedNoteHint sinh ghi chú cảnh báo khi kịch bản tự COMMIT đóng giao dịch bọc ngoài của trình chạy.
func BuildRunnerTxClosedNoteHint(note RunnerTxClosedNote, lang string) string {
	loc := fmt.Sprintf("%s:%d", note.File, note.Line)
	if strings.EqualFold(strings.TrimSpace(lang), "vi") {
		return fmt.Sprintf("Kịch bản tại %s đã tự gọi COMMIT/ROLLBACK làm đóng giao dịch bọc ngoài của trình chạy; nên chuyển lệnh ngoài giao dịch sang outOfBandDir thay vì ngắt giao dịch thủ công.", loc)
	}
	return fmt.Sprintf("Script at %s explicitly issued COMMIT/ROLLBACK closing the runner's outer transaction; prefer placing non-transactional statements in outOfBandDir instead of manual mid-script commits.", loc)
}

func buildCreateIndexOOBHint(v TxViolation, oobDir, stepTag string, isVI bool) string {
	stmtLabel := "CREATE INDEX CONCURRENTLY"
	if v.IsUnique {
		stmtLabel = "CREATE UNIQUE INDEX CONCURRENTLY"
	}
	targetFile := oobDir + "/" + stepTag + "_oob_indexes.sql"
	if isVI {
		return fmt.Sprintf("Chuyển lệnh %s sang tệp chạy ngoài giao dịch %s (không mở BEGIN/COMMIT) để trình chạy thực thi an toàn và vẫn đối soát khớp 100%% với snapshot.json.", stmtLabel, targetFile)
	}
	return fmt.Sprintf("Move %s into the out-of-band file %s (outside any transaction) so it runs safely while staying 100%% synchronized with snapshot.json drift verification.", stmtLabel, targetFile)
}

func buildOOBMoveHint(stmtLabel, targetFile string, isVI bool) string {
	if isVI {
		return fmt.Sprintf("Chuyển lệnh %s sang tệp chạy ngoài giao dịch %s (không bọc BEGIN/COMMIT).", stmtLabel, targetFile)
	}
	return fmt.Sprintf("Move %s into the out-of-band file %s and execute it outside any transaction.", stmtLabel, targetFile)
}

func buildUnsafeEnumHint(v TxViolation, isVI bool) string {
	enumRef := quoteTxIdent(normalizeTxSchema(v.Schema)) + "." + quoteTxIdent(cleanTxIdent(v.ObjectName))
	var base string
	if isVI {
		base = fmt.Sprintf("Tách lệnh ALTER TYPE %s ADD VALUE ... sang một migration riêng và COMMIT hoàn tất trước khi sử dụng giá trị enum mới ở migration kế tiếp.", enumRef)
	} else {
		base = fmt.Sprintf("Split ALTER TYPE %s ADD VALUE ... into its own migration and COMMIT it before referencing the new enum value in a subsequent migration.", enumRef)
	}
	if v.InMultiStmtBatch {
		if isVI {
			return base + " Đồng thời tách khối lệnh bằng --> statement-breakpoint để tránh giao dịch ngầm định trong cùng batch."
		}
		return base + " Also separate statements with --> statement-breakpoint to avoid an implicit multi-statement batch transaction."
	}
	return base
}

func buildTxContextAdvice(v TxViolation, isVI bool) string {
	var parts []string
	if v.InExplicitTx {
		if isVI {
			parts = append(parts, "Gỡ bỏ khối BEGIN/COMMIT bao quanh lệnh CONCURRENTLY.")
		} else {
			parts = append(parts, "Remove the surrounding explicit BEGIN/COMMIT block around the CONCURRENTLY statement.")
		}
	}
	if v.InMultiStmtBatch {
		if isVI {
			parts = append(parts, "Tách riêng lệnh bằng --> statement-breakpoint để tránh PostgreSQL tự bọc giao dịch ngầm định cho multi-statement batch.")
		} else {
			parts = append(parts, "Separate statements with --> statement-breakpoint so PostgreSQL does not wrap the multi-statement batch in an implicit transaction.")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " " + strings.Join(parts, " ")
}

func normalizeOOBDir(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return defaultTxOutOfBandDir
	}
	return trimmed
}

func normalizeStepTag(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "<step>"
	}
	return trimmed
}

func quoteTxIdent(ident string) string {
	if ident == "" {
		ident = "enum_type"
	}
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}
