package domain

import "strings"

const maxPredicateDepth = 64

type constValKind int

const (
	valUnknown constValKind = iota
	valBool
	valNum
	valStr
	valNull
)

type constVal struct {
	kind constValKind
	b    bool
	num  float64
	s    string
}

type predParser struct {
	tokens  []predToken
	pos     int
	aborted bool
}

// EvalPredicateConstant gấp hằng biểu thức boolean PostgreSQL trong USING / WITH CHECK (SPEC-012 S-012.2 / BR-029).
func EvalPredicateConstant(expr string) PredicateConstantKind {
	if strings.TrimSpace(expr) == "" {
		return PredicateNonConstant
	}
	tokens, ok := tokenizePredicate(expr)
	if !ok || len(tokens) <= 1 {
		return PredicateNonConstant
	}
	p := &predParser{tokens: tokens}
	val := p.parseOr(0)
	if p.aborted || p.peek().kind != tokEOF || val.kind != valBool {
		return PredicateNonConstant
	}
	if val.b {
		return PredicateAlwaysTrue
	}
	return PredicateAlwaysFalse
}

func (p *predParser) peek() predToken {
	if p.pos >= len(p.tokens) {
		return predToken{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *predParser) next() predToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func (p *predParser) matchKeyword(upper string) bool {
	tok := p.peek()
	if tok.kind == tokIdent && tok.upper == upper {
		p.pos++
		return true
	}
	return false
}

func (p *predParser) parseOr(depth int) constVal {
	if depth > maxPredicateDepth {
		p.aborted = true
		return constVal{}
	}
	left := p.parseAnd(depth + 1)
	for !p.aborted && p.matchKeyword("OR") {
		right := p.parseAnd(depth + 1)
		switch {
		case (left.kind == valBool && left.b) || (right.kind == valBool && right.b):
			left = constVal{kind: valBool, b: true}
		case left.kind == valBool && right.kind == valBool && !left.b && !right.b:
			left = constVal{kind: valBool, b: false}
		default:
			left = constVal{}
		}
	}
	return left
}

func (p *predParser) parseAnd(depth int) constVal {
	if depth > maxPredicateDepth {
		p.aborted = true
		return constVal{}
	}
	left := p.parseNot(depth + 1)
	for !p.aborted && p.matchKeyword("AND") {
		right := p.parseNot(depth + 1)
		switch {
		case (left.kind == valBool && !left.b) || (right.kind == valBool && !right.b):
			left = constVal{kind: valBool, b: false}
		case left.kind == valBool && right.kind == valBool && left.b && right.b:
			left = constVal{kind: valBool, b: true}
		default:
			left = constVal{}
		}
	}
	return left
}

func (p *predParser) parseNot(depth int) constVal {
	if depth > maxPredicateDepth {
		p.aborted = true
		return constVal{}
	}
	if p.matchKeyword("NOT") {
		inner := p.parseNot(depth + 1)
		if inner.kind == valBool {
			return constVal{kind: valBool, b: !inner.b}
		}
		return constVal{}
	}
	return p.parseComparison(depth + 1)
}

func (p *predParser) parseComparison(depth int) constVal {
	left := p.parsePostfix(depth + 1)
	if p.peek().kind == tokOp {
		op := p.next().text
		right := p.parsePostfix(depth + 1)
		left = evalComparison(op, left, right)
	}
	if p.matchKeyword("IS") {
		negated := p.matchKeyword("NOT")
		left = p.evalIsClause(left, negated)
	}
	if left.kind == valUnknown {
		p.skipOpaqueTail(depth + 1)
	}
	return left
}

func (p *predParser) evalIsClause(left constVal, negated bool) constVal {
	switch {
	case p.matchKeyword("NULL"):
		if left.kind == valNull {
			return constVal{kind: valBool, b: !negated}
		}
		if left.kind == valBool || left.kind == valNum || left.kind == valStr {
			return constVal{kind: valBool, b: negated}
		}
		return constVal{}
	case p.matchKeyword("TRUE"):
		if left.kind == valBool {
			return constVal{kind: valBool, b: left.b == !negated}
		}
		if left.kind == valNull {
			return constVal{kind: valBool, b: negated}
		}
		return constVal{}
	case p.matchKeyword("FALSE"):
		if left.kind == valBool {
			return constVal{kind: valBool, b: left.b == negated}
		}
		if left.kind == valNull {
			return constVal{kind: valBool, b: negated}
		}
		return constVal{}
	default:
		return constVal{}
	}
}

func (p *predParser) parsePostfix(depth int) constVal {
	val := p.parsePrimary(depth + 1)
	for p.peek().kind == tokCast {
		p.next()
		typeName := p.readTypeName()
		if isBoolTypeName(typeName) {
			val = castToBool(val)
		} else {
			val = constVal{}
		}
	}
	return val
}
