// Package toydb is a tiny read-only database/sql driver used only for teaching.
//
// It understands just enough SQL to show why string concatenation is dangerous:
//
//	SELECT a, b FROM products WHERE x = 'y' AND z = ? OR ... -- comment
//
// The handlers use the ordinary database/sql API, so the lesson carries over to
// a real driver. Never use this package for anything else.
package toydb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Row maps a column name to its value.
type Row map[string]string

// Open returns a *sql.DB that serves the given tables.
func Open(tables map[string][]Row) *sql.DB { return sql.OpenDB(connector{tables}) }

type connector struct{ tables map[string][]Row }

func (c connector) Connect(context.Context) (driver.Conn, error) { return conn(c), nil }
func (c connector) Driver() driver.Driver                        { return drv{} }

type drv struct{}

func (drv) Open(string) (driver.Conn, error) { return nil, errors.New("toydb: use toydb.Open") }

type conn struct{ tables map[string][]Row }

func (c conn) Prepare(q string) (driver.Stmt, error) { return parse(c.tables, q) }
func (c conn) Close() error                          { return nil }
func (c conn) Begin() (driver.Tx, error)             { return nil, errors.New("toydb: read-only") }

type token struct {
	kind byte // 'w' word, 's' string literal, 'p' punctuation
	text string
}

func lex(q string) ([]token, error) {
	var out []token
	for i := 0; i < len(q); {
		switch c := q[i]; {
		case c == ' ' || c == '\t' || c == '\n':
			i++
		case strings.HasPrefix(q[i:], "--"):
			return out, nil
		case c == '\'':
			var b strings.Builder
			for i++; ; i++ {
				if i >= len(q) {
					return nil, errors.New("syntax error: unterminated string")
				}
				if q[i] == '\'' {
					if i+1 < len(q) && q[i+1] == '\'' { // '' is an escaped quote
						i++
					} else {
						i++
						break
					}
				}
				b.WriteByte(q[i])
			}
			out = append(out, token{'s', b.String()})
		case strings.IndexByte("=,?", c) >= 0:
			out = append(out, token{'p', string(c)})
			i++
		default:
			j := i
			for j < len(q) && (q[j] == '_' || q[j] >= '0' && q[j] <= '9' || q[j]|32 >= 'a' && q[j]|32 <= 'z') {
				j++
			}
			if j == i {
				return nil, fmt.Errorf("syntax error near %q", q[i:])
			}
			out = append(out, token{'w', q[i:j]})
			i = j
		}
	}
	return out, nil
}

type operand struct {
	column, literal string
	param           int // -1 when this is not a placeholder
}

func (o operand) value(r Row, args []driver.Value) string {
	switch {
	case o.param >= 0:
		return fmt.Sprint(args[o.param])
	case o.column != "":
		return r[o.column]
	}
	return o.literal
}

type comparison struct{ left, right operand }

type stmt struct {
	cols   []string
	rows   []Row
	where  [][]comparison // OR of ANDs
	params int
}

type parser struct {
	toks   []token
	params int
}

func (p *parser) next() token {
	if len(p.toks) == 0 {
		return token{}
	}
	t := p.toks[0]
	p.toks = p.toks[1:]
	return t
}

func (p *parser) keyword(k string) bool {
	if len(p.toks) > 0 && p.toks[0].kind == 'w' && strings.EqualFold(p.toks[0].text, k) {
		p.toks = p.toks[1:]
		return true
	}
	return false
}

func (p *parser) operand() (operand, error) {
	switch t := p.next(); {
	case t.kind == 's':
		return operand{literal: t.text, param: -1}, nil
	case t.kind == 'w':
		return operand{column: t.text, param: -1}, nil
	case t.text == "?":
		p.params++
		return operand{param: p.params - 1}, nil
	default:
		return operand{}, fmt.Errorf("syntax error near %q", t.text)
	}
}

func parse(tables map[string][]Row, q string) (*stmt, error) {
	toks, err := lex(q)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	if !p.keyword("SELECT") {
		return nil, errors.New("syntax error: expected SELECT")
	}
	s := &stmt{}
	for {
		s.cols = append(s.cols, p.next().text)
		if len(p.toks) == 0 || p.toks[0].text != "," {
			break
		}
		p.next()
	}
	if !p.keyword("FROM") {
		return nil, errors.New("syntax error: expected FROM")
	}
	name := p.next().text
	rows, ok := tables[name]
	if !ok {
		return nil, fmt.Errorf("no such table: %s", name)
	}
	s.rows = rows
	if p.keyword("WHERE") {
		group := []comparison{}
		for {
			l, err := p.operand()
			if err != nil {
				return nil, err
			}
			if t := p.next(); t.text != "=" || t.kind != 'p' {
				return nil, fmt.Errorf("syntax error near %q", t.text)
			}
			r, err := p.operand()
			if err != nil {
				return nil, err
			}
			group = append(group, comparison{l, r})
			if p.keyword("AND") {
				continue
			}
			s.where = append(s.where, group)
			if !p.keyword("OR") {
				break
			}
			group = []comparison{}
		}
	}
	if len(p.toks) > 0 {
		return nil, fmt.Errorf("syntax error near %q", p.toks[0].text)
	}
	s.params = p.params
	return s, nil
}

func (s *stmt) Close() error  { return nil }
func (s *stmt) NumInput() int { return s.params }
func (s *stmt) Exec([]driver.Value) (driver.Result, error) {
	return nil, errors.New("toydb: read-only")
}

func (s *stmt) Query(args []driver.Value) (driver.Rows, error) {
	res := &result{cols: s.cols}
	for _, r := range s.rows {
		if s.matches(r, args) {
			res.rows = append(res.rows, r)
		}
	}
	return res, nil
}

func (s *stmt) matches(r Row, args []driver.Value) bool {
	if s.where == nil {
		return true
	}
	for _, group := range s.where {
		ok := true
		for _, c := range group {
			ok = ok && c.left.value(r, args) == c.right.value(r, args)
		}
		if ok {
			return true
		}
	}
	return false
}

type result struct {
	cols []string
	rows []Row
}

func (r *result) Columns() []string { return r.cols }
func (r *result) Close() error      { return nil }
func (r *result) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return io.EOF
	}
	for i, c := range r.cols {
		dest[i] = r.rows[0][c]
	}
	r.rows = r.rows[1:]
	return nil
}
