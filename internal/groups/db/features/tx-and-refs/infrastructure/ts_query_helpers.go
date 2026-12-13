package infrastructure

import (
	"slices"
	"strings"
)

const maxBracketScanTokens = 1024

func findMatchingClose(toks []tsToken, openIdx int, openText, closeText string) int {
	return findMatchingCloseBounded(toks, openIdx, openText, closeText, maxBracketScanTokens)
}

func findMatchingCloseBounded(toks []tsToken, openIdx int, openText, closeText string, maxScan int) int {
	depth := 0
	limit := min(len(toks), openIdx+maxScan)
	for i := openIdx; i < limit; i++ {
		switch toks[i].Text {
		case openText:
			depth++
		case closeText:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func findArrowCallback(toks []tsToken, start int) (string, int, int) {
	if start >= len(toks) {
		return "", -1, -1
	}
	param := ""
	arrowIdx := -1
	if toks[start].Kind == tokIdent && start+1 < len(toks) && toks[start+1].Text == "=>" {
		param, arrowIdx = toks[start].Text, start+1
	} else if toks[start].Text == "(" {
		closeParen := findMatchingClose(toks, start, "(", ")")
		if closeParen > start+1 && toks[start+1].Kind == tokIdent && closeParen+1 < len(toks) && toks[closeParen+1].Text == "=>" {
			param, arrowIdx = toks[start+1].Text, closeParen+1
		}
	}
	if param == "" || arrowIdx+1 >= len(toks) {
		return "", -1, -1
	}
	bodyStart := arrowIdx + 1
	if toks[bodyStart].Text == "{" || toks[bodyStart].Text == "(" || toks[bodyStart].Text == "[" {
		closeMap := map[string]string{"{": "}", "(": ")", "[": "]"}
		end := findMatchingClose(toks, bodyStart, toks[bodyStart].Text, closeMap[toks[bodyStart].Text])
		return param, bodyStart, end
	}
	depth := 0
	for i := bodyStart; i < len(toks); i++ {
		switch toks[i].Text {
		case "(", "{", "[":
			depth++
		case ")", "}", "]":
			if depth == 0 {
				return param, bodyStart, i
			}
			depth--
		case ",", ";":
			if depth == 0 {
				return param, bodyStart, i
			}
		}
	}
	return param, bodyStart, len(toks)
}

func collectTemplateStaticText(toks []tsToken, headIdx int) string {
	var b strings.Builder
	b.WriteString(toks[headIdx].Value)
	b.WriteByte(' ')
	nested := 0
	limit := min(len(toks), headIdx+maxBracketScanTokens)
	for i := headIdx + 1; i < limit; i++ {
		switch toks[i].Kind {
		case tokTemplateHead:
			nested++
		case tokTemplateMiddle:
			if nested == 0 {
				b.WriteString(toks[i].Value)
				b.WriteByte(' ')
			}
		case tokTemplateTail:
			if nested == 0 {
				b.WriteString(toks[i].Value)
				return b.String()
			}
			nested--
		}
	}
	return b.String()
}

func isSQLCallArgument(toks []tsToken, idx int) bool {
	if idx < 2 || toks[idx-1].Text != "(" {
		return false
	}
	fn := strings.ToLower(toks[idx-2].Text)
	return fn == "query" || fn == "execute" || fn == "unsafe" || fn == "raw"
}

func collectConcatStrings(toks []tsToken, start int) string {
	var b strings.Builder
	b.WriteString(toks[start].Value)
	b.WriteByte(' ')
	for i := start + 1; i < len(toks) && i < start+25; i++ {
		if toks[i].Text == ";" || toks[i].Text == ")" || toks[i].Text == "," {
			break
		}
		if isStringLikeTok(toks[i]) {
			b.WriteString(toks[i].Value)
			b.WriteByte(' ')
		}
	}
	return b.String()
}

func looksLikeSQLStatement(text string) bool {
	upper := " " + strings.ToUpper(strings.Join(strings.Fields(text), " ")) + " "
	return (strings.Contains(upper, " SELECT ") && strings.Contains(upper, " FROM ")) ||
		strings.Contains(upper, " INSERT INTO ") ||
		(strings.Contains(upper, " UPDATE ") && strings.Contains(upper, " SET ")) ||
		strings.Contains(upper, " DELETE FROM ") ||
		strings.Contains(upper, " ALTER TABLE ") ||
		strings.Contains(upper, " DROP TABLE ")
}

func extractTablesFromTokenRange(toks []tsToken, start, end int) []string {
	if end < 0 || start >= end || start >= len(toks) {
		return nil
	}
	var b strings.Builder
	for i := start; i < end && i < len(toks); i++ {
		if toks[i].Kind == tokString || toks[i].Kind == tokTemplateNoSub ||
			toks[i].Kind == tokTemplateHead || toks[i].Kind == tokTemplateMiddle || toks[i].Kind == tokTemplateTail {
			b.WriteString(toks[i].Value)
			b.WriteByte(' ')
		}
	}
	return extractSQLTablesFromText(b.String())
}

func extractSQLTablesFromText(text string) []string {
	words := strings.Fields(text)
	var tables []string
	for i := 0; i+1 < len(words); i++ {
		kw := strings.ToUpper(strings.Trim(words[i], "();,"))
		if kw != "FROM" && kw != "JOIN" && kw != "INTO" && kw != "UPDATE" && kw != "TABLE" {
			continue
		}
		cand := strings.Trim(words[i+1], "();,\"'`")
		if dot := strings.LastIndexByte(cand, '.'); dot >= 0 {
			cand = strings.Trim(cand[dot+1:], "\"'`")
		}
		cand = strings.ToLower(cand)
		if isSafeSQLIdent(cand) && cand != "only" && cand != "select" {
			tables = append(tables, cand)
		}
	}
	return tables
}

func isSafeSQLIdent(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '_' {
			return false
		}
	}
	return true
}

func unionSQLTables(base, extra []string) []string {
	seen := make(map[string]bool, len(base)+len(extra))
	for _, t := range base {
		if t != "" {
			seen[t] = true
		}
	}
	for _, t := range extra {
		if t != "" {
			seen[t] = true
		}
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	slices.Sort(out)
	return out
}
