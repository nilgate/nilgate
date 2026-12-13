package infrastructure

import (
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/domain"
)

type drizzleTableMeta struct {
	VarName      string
	Schema       string
	SQLTableName string
	DeclFile     string
	Columns      map[string]string
}

type tsTokenizedFile struct {
	Path   string
	Tokens []tsToken
}

type schemaRegistry struct {
	TablesByVar map[string]*drizzleTableMeta
	TablesBySQL map[string]*drizzleTableMeta
	FileTables  map[string][]*drizzleTableMeta
}

func extractDrizzleSchemas(files []tsTokenizedFile) (*schemaRegistry, []domain.TSStaticReference) {
	reg := &schemaRegistry{
		TablesByVar: make(map[string]*drizzleTableMeta),
		TablesBySQL: make(map[string]*drizzleTableMeta),
		FileTables:  make(map[string][]*drizzleTableMeta),
	}
	var staticRefs []domain.TSStaticReference
	for _, f := range files {
		schemaVars := collectPGSchemaVars(f.Tokens)
		refs := extractFileDrizzleTables(f, schemaVars, reg)
		staticRefs = append(staticRefs, refs...)
	}
	resolveBarrelReExports(files, reg)
	return reg, staticRefs
}

func collectPGSchemaVars(toks []tsToken) map[string]string {
	out := make(map[string]string)
	for i := 0; i+4 < len(toks); i++ {
		if toks[i].Kind != tokIdent || toks[i+1].Text != "=" {
			continue
		}
		callIdx := i + 2
		if callIdx+2 < len(toks) && toks[callIdx].Kind == tokIdent && toks[callIdx+1].Text == "." {
			callIdx += 2
		}
		if callIdx+2 < len(toks) && toks[callIdx].Kind == tokIdent && toks[callIdx].Text == "pgSchema" &&
			toks[callIdx+1].Text == "(" && isStringLikeTok(toks[callIdx+2]) {
			if name := strings.TrimSpace(toks[callIdx+2].Value); name != "" {
				out[toks[i].Text] = name
			}
		}
	}
	return out
}

func extractFileDrizzleTables(f tsTokenizedFile, schemaVars map[string]string, reg *schemaRegistry) []domain.TSStaticReference {
	var refs []domain.TSStaticReference
	toks := f.Tokens
	for i := 0; i < len(toks); i++ {
		if toks[i].Kind != tokIdent {
			continue
		}
		eqIdx := findAssignAfterVar(toks, i)
		if eqIdx < 0 || eqIdx+1 >= len(toks) {
			continue
		}
		schema, openParen, ok := matchPGTableCall(toks, eqIdx+1, schemaVars)
		if !ok || openParen+1 >= len(toks) || !isStringLikeTok(toks[openParen+1]) {
			continue
		}
		sqlTable := strings.TrimSpace(toks[openParen+1].Value)
		if sqlTable == "" {
			continue
		}
		meta := &drizzleTableMeta{
			VarName:      toks[i].Text,
			Schema:       schema,
			SQLTableName: sqlTable,
			DeclFile:     f.Path,
			Columns:      make(map[string]string),
		}
		colObjStart := findSecondArgBrace(toks, openParen)
		if colObjStart > 0 {
			colRefs, colObjEnd := parsePGTableColumns(f.Path, toks, colObjStart, meta)
			refs = append(refs, colRefs...)
			if colObjEnd > 0 {
				refs = append(refs, parsePGTableThirdArgRefs(f.Path, toks, colObjEnd, meta)...)
			}
		}
		reg.TablesByVar[meta.VarName] = meta
		reg.TablesBySQL[strings.ToLower(meta.SQLTableName)] = meta
		reg.FileTables[f.Path] = append(reg.FileTables[f.Path], meta)
	}
	return refs
}

func findAssignAfterVar(toks []tsToken, varIdx int) int {
	if varIdx > 0 && toks[varIdx-1].Kind == tokIdent &&
		(toks[varIdx-1].Text == "const" || toks[varIdx-1].Text == "let" || toks[varIdx-1].Text == "var") {
		if varIdx+1 < len(toks) && toks[varIdx+1].Text == "=" {
			return varIdx + 1
		}
		if varIdx+1 < len(toks) && toks[varIdx+1].Text == ":" {
			depth := 0
			for j := varIdx + 2; j < len(toks) && j < varIdx+40; j++ {
				if toks[j].Text == "(" || toks[j].Text == "{" || toks[j].Text == "[" || toks[j].Text == "<" {
					depth++
				} else if toks[j].Text == ")" || toks[j].Text == "}" || toks[j].Text == "]" || toks[j].Text == ">" {
					depth--
				} else if toks[j].Text == "=" && depth <= 0 {
					return j
				} else if toks[j].Text == ";" {
					return -1
				}
			}
		}
	}
	return -1
}

func matchPGTableCall(toks []tsToken, start int, schemaVars map[string]string) (string, int, bool) {
	if start+1 < len(toks) && toks[start].Kind == tokIdent && toks[start].Text == "pgTable" && toks[start+1].Text == "(" {
		return "public", start + 1, true
	}
	if start+3 < len(toks) && toks[start].Kind == tokIdent && toks[start+1].Text == "." &&
		toks[start+2].Kind == tokIdent && toks[start+3].Text == "(" {
		if toks[start+2].Text == "pgTable" {
			return "public", start + 3, true
		}
		if toks[start+2].Text == "table" {
			if sc, ok := schemaVars[toks[start].Text]; ok {
				return sc, start + 3, true
			}
			return "public", start + 3, true
		}
	}
	return "", -1, false
}

func findSecondArgBrace(toks []tsToken, openParen int) int {
	depth := 0
	for i := openParen + 1; i < len(toks); i++ {
		switch toks[i].Text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth == 0 {
				return -1
			}
			depth--
		case ",":
			if depth == 0 && i+1 < len(toks) && toks[i+1].Text == "{" {
				return i + 1
			}
		}
	}
	return -1
}

func parsePGTableColumns(file string, toks []tsToken, braceStart int, meta *drizzleTableMeta) ([]domain.TSStaticReference, int) {
	var refs []domain.TSStaticReference
	depth := 0
	for i := braceStart + 1; i < len(toks); i++ {
		switch toks[i].Text {
		case "{", "(", "[":
			depth++
		case "}", ")", "]":
			if depth == 0 && toks[i].Text == "}" {
				return refs, i
			}
			depth--
		}
		if depth == 0 && (toks[i].Kind == tokIdent || toks[i].Kind == tokString) && i+1 < len(toks) && toks[i+1].Text == ":" {
			propName := toks[i].Text
			if toks[i].Kind == tokString {
				propName = toks[i].Value
			}
			sqlCol := extractFirstCallStringArg(toks, i+2)
			meta.Columns[propName] = sqlCol
			refs = append(refs, domain.TSStaticReference{
				File: file, Line: toks[i].Line, Column: toks[i].Col,
				Schema: meta.Schema, TableName: meta.SQLTableName,
				PropertyName: propName, SQLColumnName: sqlCol,
			})
		}
	}
	return refs, -1
}

func parsePGTableThirdArgRefs(file string, toks []tsToken, colObjEnd int, meta *drizzleTableMeta) []domain.TSStaticReference {
	if colObjEnd+2 >= len(toks) || toks[colObjEnd+1].Text != "," {
		return nil
	}
	param, bodyStart, bodyEnd := findArrowCallback(toks, colObjEnd+2)
	if param == "" || bodyStart < 0 || bodyEnd <= bodyStart {
		return nil
	}
	return extractAliasMemberRefs(file, toks[bodyStart:bodyEnd], map[string]*drizzleTableMeta{param: meta})
}

func extractFirstCallStringArg(toks []tsToken, start int) string {
	for i := start; i < len(toks) && i < start+12; i++ {
		if toks[i].Text == "," || toks[i].Text == "}" {
			return ""
		}
		if toks[i].Text == "(" {
			if i+1 < len(toks) && isStringLikeTok(toks[i+1]) {
				return strings.TrimSpace(toks[i+1].Value)
			}
			return ""
		}
	}
	return ""
}

func isStringLikeTok(tok tsToken) bool {
	return tok.Kind == tokString || tok.Kind == tokTemplateNoSub
}
