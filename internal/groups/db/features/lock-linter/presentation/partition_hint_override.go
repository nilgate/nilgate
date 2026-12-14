package presentation

import (
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/application"
	"github.com/nilgate/nilgate/internal/groups/db/shared/partitionhint"
)

// PartitionHintContext ngữ cảnh thư mục out-of-band và bảng phân vùng cho bộ ghi đè gợi ý NG-DB-SQK-*.
type PartitionHintContext struct {
	KnownPartitionedTables map[string]bool
	OutOfBandDir           string
	FileStepTags           map[string]string
}

// OverridePartitionedIndexHint ghi đè gợi ý NG-DB-SQK-R01 trên bảng cha phân vùng sang quy trình 3 bước ON ONLY -> ATTACH PARTITION.
func OverridePartitionedIndexHint(item application.LockLintFinding, defaultHint, lang string, pctx PartitionHintContext) string {
	if !item.Spec.IsIndexCreationRule || !isKnownPartitionedTable(pctx.KnownPartitionedTables, item.Schema, item.Table) {
		return defaultHint
	}
	stepTag := ""
	if pctx.FileStepTags != nil {
		stepTag = pctx.FileStepTags[item.File]
	}
	return partitionhint.BuildThreeStepPartitionIndexHint(partitionhint.PartitionIndexSpec{
		Schema:       item.Schema,
		ParentTable:  item.Table,
		IndexName:    item.IndexName,
		Columns:      item.Columns,
		IsUnique:     item.IsUnique,
		OutOfBandDir: pctx.OutOfBandDir,
		StepTag:      stepTag,
		Lang:         lang,
	})
}

func isKnownPartitionedTable(known map[string]bool, schema, table string) bool {
	if len(known) == 0 || strings.TrimSpace(table) == "" {
		return false
	}
	s := cleanPartitionIdent(schema)
	if s == "" {
		s = "public"
	}
	t := cleanPartitionIdent(table)
	return known[s+"."+t] || known[t]
}

func cleanPartitionIdent(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = strings.ReplaceAll(s[1:len(s)-1], `""`, `"`)
	}
	return strings.ToLower(strings.TrimSpace(s))
}
