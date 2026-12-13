package domain

import (
	"strconv"
	"strings"
)

func (p *predParser) parsePrimary(depth int) constVal {
	if depth > maxPredicateDepth {
		p.aborted = true
		return constVal{}
	}
	tok := p.peek()
	switch tok.kind {
	case tokLParen:
		return p.parseParenExpr(depth + 1)
	case tokNumber:
		p.next()
		return parseNumVal(tok.text, 1)
	case tokString:
		p.next()
		return constVal{kind: valStr, s: tok.text}
	case tokOther:
		if (tok.text == "-" || tok.text == "+") && p.pos+1 < len(p.tokens) && p.tokens[p.pos+1].kind == tokNumber {
			p.next()
			numTok := p.next()
			sign := 1.0
			if tok.text == "-" {
				sign = -1.0
			}
			return parseNumVal(numTok.text, sign)
		}
		p.next()
		return constVal{}
	case tokIdent:
		return p.parseIdentPrimary(depth + 1)
	default:
		return constVal{}
	}
}

func (p *predParser) parseParenExpr(depth int) constVal {
	p.next()
	val := p.parseOr(depth + 1)
	if p.peek().kind == tokRParen {
		p.next()
		return val
	}
	p.skipUntilRParen(depth + 1)
	return constVal{}
}

func (p *predParser) parseIdentPrimary(depth int) constVal {
	tok := p.next()
	switch tok.upper {
	case "TRUE":
		return constVal{kind: valBool, b: true}
	case "FALSE":
		return constVal{kind: valBool, b: false}
	case "NULL":
		return constVal{kind: valNull}
	case "CAST":
		if p.peek().kind == tokLParen {
			return p.parseCastExpr(depth + 1)
		}
	}
	for {
		if p.peek().kind == tokOther && p.peek().text == "." {
			p.next()
			if p.peek().kind == tokIdent {
				p.next()
			}
			continue
		}
		if p.peek().kind == tokLParen {
			p.next()
			p.skipUntilRParen(depth + 1)
			continue
		}
		break
	}
	return constVal{}
}

func (p *predParser) parseCastExpr(depth int) constVal {
	p.next()
	inner := p.parseOr(depth + 1)
	if !p.matchKeyword("AS") {
		p.skipUntilRParen(depth + 1)
		return constVal{}
	}
	typeName := p.readTypeName()
	if p.peek().kind != tokRParen {
		p.skipUntilRParen(depth + 1)
		return constVal{}
	}
	p.next()
	if isBoolTypeName(typeName) {
		return castToBool(inner)
	}
	return constVal{}
}

func (p *predParser) readTypeName() string {
	var parts []string
	if p.peek().kind == tokIdent {
		parts = append(parts, p.next().upper)
		for p.peek().kind == tokOther && p.peek().text == "." {
			p.next()
			if p.peek().kind == tokIdent {
				parts = append(parts, p.next().upper)
			}
		}
	}
	if p.peek().kind == tokLParen {
		p.next()
		p.skipUntilRParen(0)
	}
	return strings.Join(parts, ".")
}

func (p *predParser) skipOpaqueTail(depth int) {
	if depth > maxPredicateDepth {
		p.aborted = true
		return
	}
	for {
		tok := p.peek()
		if tok.kind == tokEOF || tok.kind == tokRParen {
			return
		}
		if tok.kind == tokIdent && (tok.upper == "AND" || tok.upper == "OR" || tok.upper == "AS") {
			return
		}
		p.next()
		if tok.kind == tokLParen {
			p.skipUntilRParen(depth + 1)
		}
	}
}

func (p *predParser) skipUntilRParen(depth int) {
	if depth > maxPredicateDepth {
		p.aborted = true
		return
	}
	nesting := 1
	for nesting > 0 {
		tok := p.peek()
		if tok.kind == tokEOF {
			p.aborted = true
			return
		}
		p.next()
		switch tok.kind {
		case tokLParen:
			nesting++
			if depth+nesting > maxPredicateDepth {
				p.aborted = true
				return
			}
		case tokRParen:
			nesting--
		}
	}
}

func parseNumVal(text string, sign float64) constVal {
	v, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return constVal{}
	}
	return constVal{kind: valNum, num: sign * v}
}

func isBoolTypeName(upper string) bool {
	return upper == "BOOL" || upper == "BOOLEAN" || upper == "PG_CATALOG.BOOL" || upper == "PG_CATALOG.BOOLEAN"
}

func castToBool(v constVal) constVal {
	switch v.kind {
	case valBool:
		return v
	case valStr:
		switch strings.ToLower(strings.TrimSpace(v.s)) {
		case "t", "true", "1", "y", "yes", "on":
			return constVal{kind: valBool, b: true}
		case "f", "false", "0", "n", "no", "off":
			return constVal{kind: valBool, b: false}
		}
	case valNum:
		if v.num == 1 {
			return constVal{kind: valBool, b: true}
		}
		if v.num == 0 {
			return constVal{kind: valBool, b: false}
		}
	}
	return constVal{}
}

func evalComparison(op string, left, right constVal) constVal {
	if left.kind != right.kind || left.kind == valUnknown || left.kind == valNull {
		return constVal{}
	}
	var cmp int
	switch left.kind {
	case valNum:
		switch {
		case left.num < right.num:
			cmp = -1
		case left.num > right.num:
			cmp = 1
		}
	case valStr:
		cmp = strings.Compare(left.s, right.s)
	case valBool:
		if left.b != right.b {
			if !left.b {
				cmp = -1
			} else {
				cmp = 1
			}
		}
	default:
		return constVal{}
	}
	return constVal{kind: valBool, b: matchCmpOp(op, cmp)}
}

func matchCmpOp(op string, cmp int) bool {
	switch op {
	case "=":
		return cmp == 0
	case "<>", "!=":
		return cmp != 0
	case "<":
		return cmp < 0
	case "<=":
		return cmp <= 0
	case ">":
		return cmp > 0
	case ">=":
		return cmp >= 0
	default:
		return false
	}
}
