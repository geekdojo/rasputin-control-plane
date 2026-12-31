package proto

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// A test-only evaluator for the part of GitHub's expression language that
// PoolRunsOn emits (grant condition 3, F-1224-42): ${{ }}, ||, &&, ==,
// parentheses, string literals, null, property paths, and the functions
// contains, fromJSON, format and startsWith. It follows GitHub's documented
// semantics: && and || return an operand, not a boolean; false, 0, "" and
// null are falsy; == ignores case on strings and coerces other mismatched
// types to numbers; contains and startsWith ignore case.

type exprParser struct {
	s   string
	pos int
	ctx map[string]any
}

// evalExpr evaluates a ${{ }} expression against ctx.
func evalExpr(src string, ctx map[string]any) (any, error) {
	src = strings.TrimSpace(src)
	if !strings.HasPrefix(src, "${{") || !strings.HasSuffix(src, "}}") {
		return nil, fmt.Errorf("not a ${{ }} expression: %q", src)
	}
	p := &exprParser{s: src[3 : len(src)-2], ctx: ctx}
	v, err := p.or()
	if err != nil {
		return nil, err
	}
	p.space()
	if p.pos != len(p.s) {
		return nil, fmt.Errorf("trailing input at %d: %q", p.pos, p.s[p.pos:])
	}
	return v, nil
}

func (p *exprParser) space() {
	for p.pos < len(p.s) && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

func (p *exprParser) eat(tok string) bool {
	p.space()
	if strings.HasPrefix(p.s[p.pos:], tok) {
		p.pos += len(tok)
		return true
	}
	return false
}

func (p *exprParser) or() (any, error) {
	l, err := p.and()
	if err != nil {
		return nil, err
	}
	for p.eat("||") {
		r, err := p.and()
		if err != nil {
			return nil, err
		}
		if !truthy(l) {
			l = r
		}
	}
	return l, nil
}

func (p *exprParser) and() (any, error) {
	l, err := p.cmp()
	if err != nil {
		return nil, err
	}
	for p.eat("&&") {
		r, err := p.cmp()
		if err != nil {
			return nil, err
		}
		if truthy(l) {
			l = r
		}
	}
	return l, nil
}

func (p *exprParser) cmp() (any, error) {
	l, err := p.unary()
	if err != nil {
		return nil, err
	}
	if p.eat("==") {
		r, err := p.unary()
		if err != nil {
			return nil, err
		}
		return looseEqual(l, r), nil
	}
	return l, nil
}

func (p *exprParser) unary() (any, error) {
	p.space()
	if p.eat("(") {
		v, err := p.or()
		if err != nil {
			return nil, err
		}
		if !p.eat(")") {
			return nil, fmt.Errorf("missing ) at %d", p.pos)
		}
		return v, nil
	}
	if p.pos < len(p.s) && p.s[p.pos] == '\'' {
		return p.str()
	}
	id := p.ident()
	if id == "" {
		return nil, fmt.Errorf("unexpected input at %d: %q", p.pos, p.s[p.pos:])
	}
	if id == "null" {
		return nil, nil
	}
	if p.eat("(") {
		var args []any
		if !p.eat(")") {
			for {
				a, err := p.or()
				if err != nil {
					return nil, err
				}
				args = append(args, a)
				if p.eat(")") {
					break
				}
				if !p.eat(",") {
					return nil, fmt.Errorf("missing , or ) at %d", p.pos)
				}
			}
		}
		return call(id, args)
	}
	var v any = p.ctx
	for _, part := range strings.Split(id, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, nil
		}
		v = m[part]
	}
	return v, nil
}

func (p *exprParser) ident() string {
	p.space()
	start := p.pos
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c == '_' || c == '.' || c == '-' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			p.pos++
			continue
		}
		break
	}
	return p.s[start:p.pos]
}

// str reads a single-quoted literal, where ” is a quote.
func (p *exprParser) str() (any, error) {
	p.pos++
	var b strings.Builder
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		p.pos++
		if c != '\'' {
			b.WriteByte(c)
			continue
		}
		if p.pos < len(p.s) && p.s[p.pos] == '\'' {
			b.WriteByte('\'')
			p.pos++
			continue
		}
		return b.String(), nil
	}
	return nil, fmt.Errorf("unterminated string")
}

func call(name string, args []any) (any, error) {
	switch strings.ToLower(name) {
	case "fromjson":
		var v any
		if len(args) != 1 {
			return nil, fmt.Errorf("fromJSON takes one argument")
		}
		if err := json.Unmarshal([]byte(toStr(args[0])), &v); err != nil {
			return nil, err
		}
		return v, nil
	case "contains":
		if len(args) != 2 {
			return nil, fmt.Errorf("contains takes two arguments")
		}
		if arr, ok := args[0].([]any); ok {
			for _, e := range arr {
				if looseEqual(e, args[1]) {
					return true, nil
				}
			}
			return false, nil
		}
		return strings.Contains(strings.ToLower(toStr(args[0])), strings.ToLower(toStr(args[1]))), nil
	case "startswith":
		if len(args) != 2 {
			return nil, fmt.Errorf("startsWith takes two arguments")
		}
		return strings.HasPrefix(strings.ToLower(toStr(args[0])), strings.ToLower(toStr(args[1]))), nil
	case "format":
		if len(args) < 1 {
			return nil, fmt.Errorf("format takes a format string")
		}
		out := toStr(args[0])
		for i, a := range args[1:] {
			out = strings.ReplaceAll(out, "{"+strconv.Itoa(i)+"}", toStr(a))
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown function %s", name)
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0 && !math.IsNaN(x)
	}
	return true
}

func toStr(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func toNum(v any) float64 {
	switch x := v.(type) {
	case nil:
		return 0
	case bool:
		if x {
			return 1
		}
		return 0
	case float64:
		return x
	case string:
		if strings.TrimSpace(x) == "" {
			return 0
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		if err != nil {
			return math.NaN()
		}
		return f
	}
	return math.NaN()
}

// looseEqual is GitHub's ==: strings ignore case; null equals null; other
// mismatched types compare as numbers.
func looseEqual(a, b any) bool {
	as, aok := a.(string)
	bs, bok := b.(string)
	if aok && bok {
		return strings.EqualFold(as, bs)
	}
	if a == nil && b == nil {
		return true
	}
	return toNum(a) == toNum(b)
}
