package gate

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Filters on list requests use PostgREST-style query parameters on
// document fields (dots reach into nested objects):
//
//	?done=eq.false&priority=gte.3&title=like.*milk*&tag=in.home,work&due=is.null
//
// Operators: eq, neq, gt, gte, lt, lte, like (glob: * and ?), ilike
// (case-insensitive like), in (comma list), is (null, true, false).

type filter struct {
	field []string
	op    string
	arg   string
	list  []string
}

var reserved = map[string]bool{"limit": true, "after": true, "apikey": true, "access_token": true}

var ops = map[string]bool{"eq": true, "neq": true, "gt": true, "gte": true, "lt": true, "lte": true,
	"like": true, "ilike": true, "in": true, "is": true}

const maxFilters = 20

func parseFilters(q url.Values) ([]filter, error) {
	var fs []filter
	for k, vs := range q {
		if reserved[k] {
			continue
		}
		for _, v := range vs {
			op, arg, ok := strings.Cut(v, ".")
			if !ok || !ops[op] {
				return nil, fmt.Errorf("filter %s=%q: want <op>.<value> with op one of eq, neq, gt, gte, lt, lte, like, ilike, in, is", k, v)
			}
			f := filter{field: strings.Split(k, "."), op: op, arg: arg}
			switch op {
			case "in":
				f.list = strings.Split(arg, ",")
			case "is":
				if arg != "null" && arg != "true" && arg != "false" {
					return nil, fmt.Errorf("filter %s: is.<null|true|false>", k)
				}
			}
			fs = append(fs, f)
		}
	}
	if len(fs) > maxFilters {
		return nil, fmt.Errorf("at most %d filters", maxFilters)
	}
	return fs, nil
}

func matchAll(fs []filter, data json.RawMessage) bool {
	if len(fs) == 0 {
		return true
	}
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	if dec.Decode(&m) != nil {
		return false
	}
	for _, f := range fs {
		if !f.match(m) {
			return false
		}
	}
	return true
}

func lookup(m map[string]any, field []string) (any, bool) {
	var cur any = m
	for _, f := range field {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = obj[f]; !ok {
			return nil, false
		}
	}
	return cur, true
}

func (f filter) match(m map[string]any) bool {
	v, present := lookup(m, f.field)
	if f.op == "is" {
		switch f.arg {
		case "null":
			return !present || v == nil
		case "true":
			return v == true
		default:
			return v == false
		}
	}
	if !present || v == nil {
		return f.op == "neq"
	}
	switch f.op {
	case "eq":
		return compare(v, f.arg) == 0
	case "neq":
		return compare(v, f.arg) != 0
	case "gt":
		return compare(v, f.arg) == 1
	case "gte":
		c := compare(v, f.arg)
		return c == 0 || c == 1
	case "lt":
		return compare(v, f.arg) == -1
	case "lte":
		c := compare(v, f.arg)
		return c == 0 || c == -1
	case "in":
		for _, a := range f.list {
			if compare(v, a) == 0 {
				return true
			}
		}
		return false
	case "like", "ilike":
		s, ok := v.(string)
		if !ok {
			return false
		}
		pat := f.arg
		if f.op == "ilike" {
			s, pat = strings.ToLower(s), strings.ToLower(pat)
		}
		return glob(pat, s)
	}
	return false
}

// compare orders a JSON value against a query argument: numerically for
// numbers, as text for strings, true/false for booleans. It returns -1, 0
// or 1, or 2 when the two are not comparable.
func compare(v any, arg string) int {
	switch x := v.(type) {
	case json.Number:
		a, err1 := strconv.ParseFloat(arg, 64)
		b, err2 := x.Float64()
		if err1 != nil || err2 != nil {
			return 2
		}
		switch {
		case b < a:
			return -1
		case b > a:
			return 1
		}
		return 0
	case string:
		return strings.Compare(x, arg)
	case bool:
		if arg != "true" && arg != "false" {
			return 2
		}
		if x == (arg == "true") {
			return 0
		}
		return 2
	}
	return 2
}

// glob matches s against a pattern where * is any run of characters and ?
// is any one character.
func glob(pat, s string) bool {
	p, r := []rune(pat), []rune(s)
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(r) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == r[si]):
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi, mark = star+1, mark+1
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
