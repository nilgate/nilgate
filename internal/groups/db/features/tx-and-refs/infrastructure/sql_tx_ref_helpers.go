package infrastructure

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/application"
	"github.com/nilgate/nilgate/internal/pgparse"
	pg_query "github.com/pganalyze/pg_query_go/v6"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const drizzleBreakpointMarker = "--> statement-breakpoint"

func toSQLParseFailure(filePath string, err error) *application.SQLParseFailure {
	pf := &application.SQLParseFailure{File: filePath, Line: 1, Column: 1, Category: "syntax_error"}
	var diag *pgparse.ParseDiagnostic
	if errors.As(err, &diag) {
		if diag.Line > 0 {
			pf.Line = diag.Line
		}
		if diag.Column > 0 {
			pf.Column = diag.Column
		}
		if diag.Category != "" {
			pf.Category = string(diag.Category)
		}
	}
	return pf
}

func findBreakpointOffsets(sqlText string) []int {
	scanRes, err := pgparse.ScanProto(sqlText)
	if err != nil {
		return nil
	}
	var offsets []int
	for _, tok := range scanRes.GetTokens() {
		if tok.GetToken() != pg_query.Token_SQL_COMMENT {
			continue
		}
		start, end := int(tok.GetStart()), int(tok.GetEnd())
		if start >= 0 && end <= len(sqlText) && start <= end &&
			strings.TrimSpace(sqlText[start:end]) == drizzleBreakpointMarker {
			offsets = append(offsets, start)
		}
	}
	return offsets
}

func assignStatementBatches(stmts []pgparse.ParsedStatement, bpOffsets []int) ([]int, map[int]int) {
	idxs := make([]int, len(stmts))
	counts := make(map[int]int)
	for i, ps := range stmts {
		b := 0
		for _, off := range bpOffsets {
			if off < ps.StartOffset {
				b++
			}
		}
		idxs[i] = b
		counts[b]++
	}
	return idxs, counts
}

func collectHashedStringLiterals(node *pg_query.Node) []string {
	if node == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	var walk func(m protoreflect.Message)
	walk = func(m protoreflect.Message) {
		if ac, ok := m.Interface().(*pg_query.A_Const); ok {
			if sv := ac.GetSval(); sv != nil && sv.GetSval() != "" {
				h := hashEnumToken(sv.GetSval())
				if !seen[h] {
					seen[h] = true
					out = append(out, h)
				}
			}
			return
		}
		m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
			if fd.Kind() != protoreflect.MessageKind {
				return true
			}
			if fd.IsList() {
				list := v.List()
				for i := 0; i < list.Len(); i++ {
					walk(list.Get(i).Message())
				}
			} else if !fd.IsMap() {
				walk(v.Message())
			}
			return true
		})
	}
	walk(node.ProtoReflect())
	return out
}

func hashEnumToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

func extractPGObjectName(obj *pg_query.Node) (string, string) {
	if list := obj.GetList(); list != nil {
		return extractPGNameList(list.GetItems())
	}
	return "public", ""
}

func extractPGNameList(nodes []*pg_query.Node) (string, string) {
	var parts []string
	for _, n := range nodes {
		if s := n.GetString_(); s != nil && s.GetSval() != "" {
			parts = append(parts, s.GetSval())
		}
	}
	switch len(parts) {
	case 0:
		return "public", ""
	case 1:
		return "public", parts[0]
	default:
		return normPGSchema(parts[len(parts)-2]), parts[len(parts)-1]
	}
}

func normPGSchema(s string) string {
	if trimmed := strings.ToLower(strings.TrimSpace(s)); trimmed != "" {
		return trimmed
	}
	return "public"
}
