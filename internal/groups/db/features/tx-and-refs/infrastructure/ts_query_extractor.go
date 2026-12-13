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
	aliases, namespaces, sqlAliases := resolveFileTableAliases(f, reg)
	var staticRefs []domain.TSStaticReference
	staticRefs = append(staticRefs, extractAliasMemberRefs(f.Path, f.Tokens, aliases)...)
	staticRefs = append(staticRefs, extractDestructuredMemberRefs(f.Path, f.Tokens, aliases)...)
	staticRefs = append(staticRefs, extractNamespaceMemberRefs(f.Path, f.Tokens, namespaces, reg)...)
	staticRefs = append(staticRefs, extractRelationalQueryRefs(f.Path, f.Tokens, reg)...)

	fileTables := collectFileReferencedTables(aliases, staticRefs)
	dynRefs := extractDynamicSQLRefs(f.Path, f.Tokens, fileTables, sqlAliases)
	return staticRefs, dynRefs
}

func resolveFileTableAliases(f tsTokenizedFile, reg *schemaRegistry) (map[string]*drizzleTableMeta, map[string]bool, map[string]bool) {
	aliases := make(map[string]*drizzleTableMeta)
	namespaces := make(map[string]bool)
	sqlAliases := map[string]bool{"sql": true}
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
			parseNamedImportAliases(toks, i+2, reg, aliases, sqlAliases)
		}
	}
	return aliases, namespaces, sqlAliases
}

func parseNamedImportAliases(toks []tsToken, start int, reg *schemaRegistry, aliases map[string]*drizzleTableMeta, sqlAliases map[string]bool) {
	for j := start; j < len(toks) && toks[j].Text != "}"; j++ {
		if toks[j].Kind != tokIdent || toks[j].Text == "type" {
			continue
		}
		orig, local := toks[j].Text, toks[j].Text
		if j+2 < len(toks) && toks[j+1].Text == "as" && toks[j+2].Kind == tokIdent {
			local = toks[j+2].Text
			j += 2
		}
		if orig == "sql" {
			sqlAliases[local] = true
		}
		if meta, ok := reg.TablesByVar[orig]; ok {
			aliases[local] = meta
		}
	}
}

func extractAliasMemberRefs(file string, toks []tsToken, aliases map[string]*drizzleTableMeta) []domain.TSStaticReference {
	var refs []domain.TSStaticReference
	for i := 0; i+2 < len(toks); i++ {
		if toks[i].Kind != tokIdent || (i > 0 && toks[i-1].Text == ".") {
			continue
		}
		meta, ok := aliases[toks[i].Text]
		if !ok {
			continue
		}
		if toks[i+1].Text == "." && toks[i+2].Kind == tokIdent && !ignoredDrizzleTableProps[toks[i+2].Text] {
			refs = append(refs, makeStaticColRef(file, meta, toks[i+2].Text, toks[i+2].Line, toks[i+2].Col))
			continue
		}
		if i+3 < len(toks) && toks[i+1].Text == "[" && isStringLikeTok(toks[i+2]) && toks[i+3].Text == "]" {
			prop := strings.TrimSpace(toks[i+2].Value)
			if prop != "" && !ignoredDrizzleTableProps[prop] {
				refs = append(refs, makeStaticColRef(file, meta, prop, toks[i+2].Line, toks[i+2].Col))
			}
		}
	}
	return refs
}

func extractDestructuredMemberRefs(file string, toks []tsToken, aliases map[string]*drizzleTableMeta) []domain.TSStaticReference {
	var refs []domain.TSStaticReference
	for i := 1; i+3 < len(toks); i++ {
		if toks[i].Text != "{" {
			continue
		}
		prev := toks[i-1].Text
		if prev != "const" && prev != "let" && prev != "var" && prev != "(" {
			continue
		}
		closeIdx := findMatchingCloseBounded(toks, i, "{", "}", 256)
		if closeIdx <= i || closeIdx+2 >= len(toks) || toks[closeIdx+1].Text != "=" || toks[closeIdx+2].Kind != tokIdent {
			continue
		}
		meta, ok := aliases[toks[closeIdx+2].Text]
		if !ok {
			continue
		}
		refs = append(refs, parseDestructuredPropList(file, toks[i+1:closeIdx], meta)...)
	}
	return refs
}

func parseDestructuredPropList(file string, body []tsToken, meta *drizzleTableMeta) []domain.TSStaticReference {
	var refs []domain.TSStaticReference
	depth := 0
	expectKey := true
	for i := 0; i < len(body); i++ {
		switch body[i].Text {
		case "{", "(", "[":
			depth++
			continue
		case "}", ")", "]":
			depth--
			continue
		case ",":
			if depth == 0 {
				expectKey = true
			}
			continue
		}
		if depth == 0 && expectKey && body[i].Kind == tokIdent {
			if !ignoredDrizzleTableProps[body[i].Text] {
				refs = append(refs, makeStaticColRef(file, meta, body[i].Text, body[i].Line, body[i].Col))
			}
			expectKey = false
		}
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
		refs = append(refs, makeStaticColRef(file, meta, toks[i+4].Text, toks[i+4].Line, toks[i+4].Col))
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
			refs = append(refs, makeStaticColRef(file, meta, body[i].Text, body[i].Line, body[i].Col))
		}
	}
	return refs
}

func makeStaticColRef(file string, meta *drizzleTableMeta, prop string, line, col int) domain.TSStaticReference {
	return domain.TSStaticReference{
		File: file, Line: line, Column: col,
		Schema: meta.Schema, TableName: meta.SQLTableName,
		PropertyName: prop, SQLColumnName: meta.Columns[prop],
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
