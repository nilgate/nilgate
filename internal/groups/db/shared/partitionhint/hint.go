package partitionhint

import (
	"fmt"
	"strings"
)

const defaultOutOfBandDir = "drizzle/out-of-band"

// PartitionIndexSpec chứa thông tin cấu trúc để dựng hướng dẫn tạo chỉ mục 3 bước trên bảng cha phân vùng.
type PartitionIndexSpec struct {
	Schema       string
	ParentTable  string
	IndexName    string
	Columns      []string
	IsUnique     bool
	OutOfBandDir string
	StepTag      string
	Lang         string
}

// BuildThreeStepPartitionIndexHint dựng gợi ý sửa song ngữ (en/vi) chuẩn 3 bước PostgreSQL (ON ONLY -> CONCURRENTLY trên phân vùng con -> ATTACH PARTITION).
func BuildThreeStepPartitionIndexHint(spec PartitionIndexSpec) string {
	schema := cleanIdent(spec.Schema)
	if schema == "" {
		schema = "public"
	}
	parent := cleanIdent(spec.ParentTable)
	if parent == "" {
		parent = "parent_table"
	}
	idxName := cleanIdent(spec.IndexName)
	if idxName == "" {
		idxName = "idx_" + parent + "_col"
	}
	colsExpr := formatColumnsExpr(spec.Columns)
	oobDir := strings.TrimRight(strings.TrimSpace(spec.OutOfBandDir), "/")
	if oobDir == "" {
		oobDir = defaultOutOfBandDir
	}
	stepTag := strings.TrimSpace(spec.StepTag)
	if stepTag == "" {
		stepTag = "<step>"
	}
	uniqueKW := ""
	if spec.IsUnique {
		uniqueKW = "UNIQUE "
	}

	qSchema, qParent, qIdx := quoteIdent(schema), quoteIdent(parent), quoteIdent(idxName)
	qChildIdx := quoteIdent(idxName + "_<partition>")
	oobFile := oobDir + "/" + stepTag + "_oob_indexes.sql"

	step1 := fmt.Sprintf("CREATE %sINDEX %s ON ONLY %s.%s (%s);", uniqueKW, qIdx, qSchema, qParent, colsExpr)
	step2 := fmt.Sprintf("CREATE %sINDEX CONCURRENTLY %s ON %s.\"<child_partition>\" (%s);", uniqueKW, qChildIdx, qSchema, colsExpr)
	step3 := fmt.Sprintf("ALTER INDEX %s.%s ATTACH PARTITION %s.%s;", qSchema, qIdx, qSchema, qChildIdx)

	if strings.EqualFold(strings.TrimSpace(spec.Lang), "vi") {
		return fmt.Sprintf(
			"PostgreSQL cấm chạy CONCURRENTLY trực tiếp trên bảng cha phân vùng. Thực hiện đủ 3 bước: "+
				"(1) Trong migration chính: %s "+
				"(2) Chạy ngoài giao dịch trong %s cho từng phân vùng con: %s "+
				"(3) Gắn phân vùng chỉ mục vào bảng cha: %s",
			step1, oobFile, step2, step3,
		)
	}
	return fmt.Sprintf(
		"PostgreSQL forbids CONCURRENTLY directly on a partitioned parent table. Follow the 3-step procedure: "+
			"(1) In the main migration: %s "+
			"(2) Run outside a transaction in %s for each child partition: %s "+
			"(3) Attach each child index: %s",
		step1, oobFile, step2, step3,
	)
}

func formatColumnsExpr(cols []string) string {
	formatted := make([]string, 0, len(cols))
	for _, raw := range cols {
		if c := cleanIdent(raw); c != "" {
			formatted = append(formatted, quoteIdent(c))
		}
	}
	if len(formatted) == 0 {
		return "<col>"
	}
	return strings.Join(formatted, ", ")
}

func cleanIdent(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = strings.ReplaceAll(s[1:len(s)-1], `""`, `"`)
	}
	return strings.TrimSpace(s)
}

func quoteIdent(ident string) string {
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}
