package infrastructure

import (
	"slices"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/domain"
)

var ignoredDrizzleTableProps = map[string]bool{
	"$inferSelect": true, "$inferInsert": true, "_": true,
	"getSQL": true, "enableRLS": true, "Symbol": true,
}

func extractFileQueryRefs(f tsTokenizedFile, reg *schemaRegistry) ([]domain.TSStaticReference, []domain.TSDynamicQueryRef) {
	aliases, namespaces := resolveFileTableAliases(f, reg)
	var staticRefs []domain.TSStaticReference
	staticRefs = append(staticRefs, extractAliasMemberRefs(f.Path, f.Tokens, aliases)...)
	staticRefs = append(staticRefs, extractNamespaceMemberRefs(f.Path, f.Tokens, namespaces, reg)...)
	staticRefs = append(staticRefs, extractRelationalQueryRefs(f.Path, f.Tokens, reg)...)

	fileTables := collectFileReferencedTables(aliases, staticRefs)
	dynRefs := extractDynamicSQLRefs(f.Path, f.Tokens, fileTables)
	return staticRefs, dynRefs
}

func resolveFileTableAliases(f tsTokenizedFile, reg *schemaRegistry) (map[string]*drizzleTableMeta, map[string]bool) {
	aliases := make(map[string]*drizzleTableMeta)
	namespaces := make(map[string]bool)
	for _, meta := range reg.FileTables[f.Path] {
		aliases[meta.VarName] = meta
	}
	toks := f.Tokens
	for i := 0; i < len(toks); i++ {
		if toks[i].Kind != tokIdent || toks[i].Text != "import" {
			continue
		}
		if i+3 < len(toks) && toks[i+1].Text == "*" && toks[i+2].Text == "as" && toks[i+3].Kind == tokIdent {
			namespaces[toks[i+3].Text] = true
			continue
		}
		if i+1 < len(toks) && toks[i+1].Text == "{" {
			parseNamedImportAliases(toks, i+2, reg, aliases)
		}
	}
	return aliases, namespaces
}

func parseNamedImportAliases(toks []tsToken, start int, reg *schemaRegistry, aliases map[string]*drizzleTableMeta) {
	for j := start; j < len(toks) && toks[j].Text != "}"; j++ {
		if toks[j].Kind != tokIdent || toks[j].Text == "type" {
			continue
		}
		orig := toks[j].Text
		local := orig
		if j+2 < len(toks) && toks[j+1].Text == "as" && toks[j+2].Kind == tokIdent {
			local = toks[j+2].Text
			j += 2
		}
		if meta, ok := reg.TablesByVar[orig]; ok {
			aliases[local] = meta
		}
	}
}

func extractAliasMemberRefs(file string, toks []tsToken, aliases map[string]*drizzleTableMeta) []domain.TSStaticReference {
	var refs []domain.TSStaticReference
	for i := 0; i+2 < len(toks); i++ {
		if toks[i].Kind != tokIdent || toks[i+1].Text != "." || toks[i+2].Kind != tokIdent {
			continue
		}
		if i > 0 && toks[i-1].Text == "." {
			continue
		}
		meta, ok := aliases[toks[i].Text]
		if !ok || ignoredDrizzleTableProps[toks[i+2].Text] {
			continue
		}
		refs = append(refs, makeStaticColRef(file, meta, toks[i+2]))
	}
	return refs
}

func extractNamespaceMemberRefs(file string, toks []tsToken, namespaces map[string]bool, reg *schemaRegistry) []domain.TSStaticReference {
	var refs []domain.TSStaticReference
	for i := 0; i+4 < len(toks); i++ {
		if toks[i].Kind != tokIdent || !namespaces[toks[i].Text] || toks[i+1].Text != "." ||
			toks[i+2].Kind != tokIdent || toks[i+3].Text != "." || toks[i+4].Kind != tokIdent {
			continue
		}
		meta, ok := reg.TablesByVar[toks[i+2].Text]
		if !ok || ignoredDrizzleTableProps[toks[i+4].Text] {
			continue
		}
		refs = append(refs, makeStaticColRef(file, meta, toks[i+4]))
	}
	return refs
}

func extractRelationalQueryRefs(file string, toks []tsToken, reg *schemaRegistry) []domain.TSStaticReference {
	var refs []domain.TSStaticReference
	for i := 0; i+5 < len(toks); i++ {
		if toks[i].Text != "." || toks[i+1].Text != "query" || toks[i+2].Text != "." ||
			toks[i+3].Kind != tokIdent || toks[i+4].Text != "." || toks[i+5].Kind != tokIdent {
			continue
		}
		meta := reg.TablesByVar[toks[i+3].Text]
		if meta == nil {
			meta = reg.TablesBySQL[strings.ToLower(toks[i+3].Text)]
		}
		if meta == nil || i+6 >= len(toks) || toks[i+6].Text != "(" {
			continue
		}
		end := findMatchingClose(toks, i+6, "(", ")")
		if end <= i+6 {
			continue
		}
		refs = append(refs, scanRelationalCallArgs(file, toks[i+7:end], meta)...)
	}
	return refs
}

func scanRelationalCallArgs(file string, args []tsToken, meta *drizzleTableMeta) []domain.TSStaticReference {
	var refs []domain.TSStaticReference
	for i := 0; i+2 < len(args); i++ {
		if args[i].Kind != tokIdent || args[i+1].Text != ":" {
			continue
		}
		if args[i].Text == "columns" && args[i+2].Text == "{" {
			end := findMatchingClose(args, i+2, "{", "}")
			if end > i+2 {
				refs = append(refs, extractTopLevelObjectKeyRefs(file, args[i+3:end], meta)...)
			}
		} else if args[i].Text == "where" || args[i].Text == "orderBy" {
			param, bStart, bEnd := findArrowCallback(args, i+2)
			if param != "" && bStart >= 0 && bEnd > bStart {
				refs = append(refs, extractAliasMemberRefs(file, args[bStart:bEnd], map[string]*drizzleTableMeta{param: meta})...)
			}
		}
	}
	return refs
}

func extractTopLevelObjectKeyRefs(file string, body []tsToken, meta *drizzleTableMeta) []domain.TSStaticReference {
	var refs []domain.TSStaticReference
	depth := 0
	for i := 0; i+1 < len(body); i++ {
		switch body[i].Text {
		case "{", "(", "[":
			depth++
		case "}", ")", "]":
			depth--
		}
		if depth == 0 && body[i].Kind == tokIdent && body[i+1].Text == ":" && !ignoredDrizzleTableProps[body[i].Text] {
			refs = append(refs, makeStaticColRef(file, meta, body[i]))
		}
	}
	return refs
}

func extractDynamicSQLRefs(file string, toks []tsToken, fileTables []string) []domain.TSDynamicQueryRef {
	var out []domain.TSDynamicQueryRef
	for i := 0; i < len(toks); i++ {
		if i+3 < len(toks) && toks[i].Kind == tokIdent && toks[i].Text == "sql" &&
			toks[i+1].Text == "." && toks[i+2].Text == "raw" && toks[i+3].Text == "(" {
			end := findMatchingClose(toks, i+3, "(", ")")
			tables := unionSQLTables(fileTables, extractTablesFromTokenRange(toks, i+4, end))
			out = append(out, domain.TSDynamicQueryRef{
				File: file, Line: toks[i].Line, Column: toks[i].Col,
				Construct: "sql.raw", ReferencedTables: tables,
			})
			continue
		}
		if toks[i].Kind == tokTemplateHead {
			if i > 0 && toks[i-1].Kind == tokIdent && toks[i-1].Text == "sql" {
				continue
			}
			staticText := collectTemplateStaticText(toks, i)
			if looksLikeSQLStatement(staticText) || isSQLCallArgument(toks, i) {
				tables := unionSQLTables(fileTables, extractSQLTablesFromText(staticText))
				out = append(out, domain.TSDynamicQueryRef{
					File: file, Line: toks[i].Line, Column: toks[i].Col,
					Construct: "dynamic_template_sql", ReferencedTables: tables,
				})
			}
			continue
		}
		if toks[i].Kind == tokString && i+1 < len(toks) && toks[i+1].Text == "+" && (i == 0 || toks[i-1].Text != "+") {
			if chainText := collectConcatStrings(toks, i); looksLikeSQLStatement(chainText) {
				tables := unionSQLTables(fileTables, extractSQLTablesFromText(chainText))
				out = append(out, domain.TSDynamicQueryRef{
					File: file, Line: toks[i].Line, Column: toks[i].Col,
					Construct: "dynamic_template_sql", ReferencedTables: tables,
				})
			}
		}
	}
	return out
}

func makeStaticColRef(file string, meta *drizzleTableMeta, propTok tsToken) domain.TSStaticReference {
	return domain.TSStaticReference{
		File: file, Line: propTok.Line, Column: propTok.Col,
		Schema: meta.Schema, TableName: meta.SQLTableName,
		PropertyName: propTok.Text, SQLColumnName: meta.Columns[propTok.Text],
	}
}

func collectFileReferencedTables(aliases map[string]*drizzleTableMeta, refs []domain.TSStaticReference) []string {
	seen := make(map[string]bool)
	for _, meta := range aliases {
		seen[strings.ToLower(meta.SQLTableName)] = true
	}
	for _, r := range refs {
		seen[strings.ToLower(r.TableName)] = true
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		if t != "" {
			out = append(out, t)
		}
	}
	slices.Sort(out)
	return out
}
