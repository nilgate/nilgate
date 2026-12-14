package infrastructure

import "github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/domain"

func extractDynamicSQLRefs(file string, toks []tsToken, fileTables []string, sqlAliases map[string]bool) []domain.TSDynamicQueryRef {
	var out []domain.TSDynamicQueryRef
	for i := 0; i < len(toks); i++ {
		if i+3 < len(toks) && toks[i].Kind == tokIdent && sqlAliases[toks[i].Text] &&
			toks[i+1].Text == "." && toks[i+2].Text == "raw" && toks[i+3].Text == "(" {
			end := findMatchingClose(toks, i+3, "(", ")")
			innerTables := extractTablesFromTokenRange(toks, i+4, end)
			enclosingText := collectEnclosingTemplateStaticText(toks, i)
			tables := unionSQLTables(unionSQLTables(fileTables, innerTables), extractSQLTablesFromText(enclosingText))
			out = append(out, domain.TSDynamicQueryRef{
				File: file, Line: toks[i].Line, Column: toks[i].Col,
				Construct: "sql.raw", ReferencedTables: tables,
			})
			continue
		}
		if toks[i].Kind == tokTemplateHead {
			if i > 0 && toks[i-1].Kind == tokIdent && sqlAliases[toks[i-1].Text] {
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
		if isStringLikeTok(toks[i]) && i+1 < len(toks) && toks[i+1].Text == "+" && (i == 0 || toks[i-1].Text != "+") {
			chainText := collectConcatStrings(toks, i)
			if looksLikeSQLStatement(chainText) {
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

func collectEnclosingTemplateStaticText(toks []tsToken, idx int) string {
	headIdx := -1
	nested := 0
	for j := idx - 1; j >= 0 && idx-j <= 256; j-- {
		switch toks[j].Kind {
		case tokTemplateTail:
			nested++
		case tokTemplateHead:
			if nested == 0 {
				headIdx = j
			} else {
				nested--
			}
		}
		if headIdx >= 0 {
			break
		}
	}
	if headIdx < 0 {
		return ""
	}
	return collectTemplateStaticText(toks, headIdx)
}

func resolveBarrelReExports(files []tsTokenizedFile, reg *schemaRegistry) {
	for range 4 {
		changed := false
		for _, f := range files {
			toks := f.Tokens
			for i := 0; i+2 < len(toks); i++ {
				if toks[i].Kind != tokIdent || toks[i].Text != "export" || toks[i+1].Text != "{" {
					continue
				}
				for j := i + 2; j < len(toks) && toks[j].Text != "}"; j++ {
					if toks[j].Kind != tokIdent || toks[j].Text == "type" {
						continue
					}
					orig, alias := toks[j].Text, toks[j].Text
					if j+2 < len(toks) && toks[j+1].Text == "as" && toks[j+2].Kind == tokIdent {
						alias = toks[j+2].Text
						j += 2
					}
					if meta, ok := reg.TablesByVar[orig]; ok && reg.TablesByVar[alias] == nil {
						reg.TablesByVar[alias] = meta
						changed = true
					}
				}
			}
		}
		if !changed {
			return
		}
	}
}
