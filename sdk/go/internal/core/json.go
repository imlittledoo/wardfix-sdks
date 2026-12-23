package core

// A strict JSON reader (SPEC section 2, "Reading JSON", and section 19 for Go).
//
// encoding/json is not used for anything received: it reads field names regardless of capitals when it fills a struct,
// turns every number into a float, and silently replaces bad UTF-8. This reader gives
//
//	nil, bool, string, Num (the number exactly as written), []any, map[string]any
//
// and refuses input that is not UTF-8, deeper than MaxDepth, or not JSON at all. A \u escape of half a surrogate pair
// becomes the three bytes of that surrogate (not valid UTF-8), so that such text never equals a proper name.

import (
	"errors"
	"strconv"
	"unicode/utf8"
)

// Num is a JSON number exactly as it was written. Int tells whether it is a whole number.
type Num string

// MarshalJSON writes the number as it was read.
func (n Num) MarshalJSON() ([]byte, error) { return []byte(n), nil }

// MaxDepth is the deepest nesting that is read; deeper input is an error, never a crash.
const MaxDepth = 512

var errJSON = errors.New("invalid JSON")

// ParseJSON reads one JSON value that fills the whole input (white space around it allowed).
func ParseJSON(b []byte) (any, error) {
	if !utf8.Valid(b) {
		return nil, errJSON
	}
	p := parser{b: b}
	p.space()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.space()
	if p.i != len(p.b) {
		return nil, errJSON
	}
	return v, nil
}

// ParseObject reads JSON whose outermost value must be an object.
func ParseObject(b []byte) (map[string]any, error) {
	v, err := ParseJSON(b)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errJSON
	}
	return m, nil
}

type parser struct {
	b []byte
	i int
}

func (p *parser) space() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *parser) literal(word string, v any) (any, error) {
	if len(p.b)-p.i >= len(word) && string(p.b[p.i:p.i+len(word)]) == word {
		p.i += len(word)
		return v, nil
	}
	return nil, errJSON
}

func (p *parser) value(depth int) (any, error) {
	if depth > MaxDepth {
		return nil, errJSON
	}
	if p.i >= len(p.b) {
		return nil, errJSON
	}
	switch c := p.b[p.i]; {
	case c == '{':
		p.i++
		m := map[string]any{}
		p.space()
		if p.i < len(p.b) && p.b[p.i] == '}' {
			p.i++
			return m, nil
		}
		for {
			p.space()
			if p.i >= len(p.b) || p.b[p.i] != '"' {
				return nil, errJSON
			}
			k, err := p.str()
			if err != nil {
				return nil, err
			}
			p.space()
			if p.i >= len(p.b) || p.b[p.i] != ':' {
				return nil, errJSON
			}
			p.i++
			p.space()
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			m[k] = v // a name given twice: the last one counts, as in Python
			p.space()
			if p.i >= len(p.b) {
				return nil, errJSON
			}
			if p.b[p.i] == ',' {
				p.i++
				continue
			}
			if p.b[p.i] == '}' {
				p.i++
				return m, nil
			}
			return nil, errJSON
		}
	case c == '[':
		p.i++
		list := []any{}
		p.space()
		if p.i < len(p.b) && p.b[p.i] == ']' {
			p.i++
			return list, nil
		}
		for {
			p.space()
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
			p.space()
			if p.i >= len(p.b) {
				return nil, errJSON
			}
			if p.b[p.i] == ',' {
				p.i++
				continue
			}
			if p.b[p.i] == ']' {
				p.i++
				return list, nil
			}
			return nil, errJSON
		}
	case c == '"':
		return p.str()
	case c == 't':
		return p.literal("true", true)
	case c == 'f':
		return p.literal("false", false)
	case c == 'n':
		return p.literal("null", nil)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	}
	return nil, errJSON
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

func (p *parser) number() (any, error) {
	start := p.i
	if p.b[p.i] == '-' {
		p.i++
	}
	if p.i >= len(p.b) || !digit(p.b[p.i]) {
		return nil, errJSON
	}
	if p.b[p.i] == '0' {
		p.i++
	} else {
		for p.i < len(p.b) && digit(p.b[p.i]) {
			p.i++
		}
	}
	if p.i < len(p.b) && p.b[p.i] == '.' {
		p.i++
		if p.i >= len(p.b) || !digit(p.b[p.i]) {
			return nil, errJSON
		}
		for p.i < len(p.b) && digit(p.b[p.i]) {
			p.i++
		}
	}
	if p.i < len(p.b) && (p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		p.i++
		if p.i < len(p.b) && (p.b[p.i] == '+' || p.b[p.i] == '-') {
			p.i++
		}
		if p.i >= len(p.b) || !digit(p.b[p.i]) {
			return nil, errJSON
		}
		for p.i < len(p.b) && digit(p.b[p.i]) {
			p.i++
		}
	}
	return Num(p.b[start:p.i]), nil
}

func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	v, err := strconv.ParseUint(string(b[:4]), 16, 32)
	return rune(v), err == nil
}

// appendSurrogate writes half a surrogate pair the way UTF-8 would if it allowed it (WTF-8).
func appendSurrogate(out []byte, r rune) []byte {
	return append(out, byte(0xE0|(r>>12)), byte(0x80|((r>>6)&0x3F)), byte(0x80|(r&0x3F)))
}

func (p *parser) str() (string, error) {
	p.i++ // the opening quote
	var out []byte
	for {
		if p.i >= len(p.b) {
			return "", errJSON
		}
		c := p.b[p.i]
		switch {
		case c == '"':
			p.i++
			return string(out), nil
		case c < 0x20:
			return "", errJSON
		case c != '\\':
			out = append(out, c)
			p.i++
			continue
		}
		p.i++
		if p.i >= len(p.b) {
			return "", errJSON
		}
		e := p.b[p.i]
		p.i++
		switch e {
		case '"', '\\', '/':
			out = append(out, e)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, ok := hex4(p.b[p.i:])
			if !ok {
				return "", errJSON
			}
			p.i += 4
			if r >= 0xD800 && r <= 0xDBFF && p.i+6 <= len(p.b) && p.b[p.i] == '\\' && p.b[p.i+1] == 'u' {
				if low, ok := hex4(p.b[p.i+2:]); ok && low >= 0xDC00 && low <= 0xDFFF {
					p.i += 6
					out = utf8.AppendRune(out, 0x10000+((r-0xD800)<<10)+(low-0xDC00))
					continue
				}
			}
			if r >= 0xD800 && r <= 0xDFFF {
				out = appendSurrogate(out, r)
			} else {
				out = utf8.AppendRune(out, r)
			}
		default:
			return "", errJSON
		}
	}
}

// --- reading values of the right kind ---------------------------------------------------------------

// Int is the value as a whole number in [lo, hi]. true, "5" and 5.0 are not 5.
func Int(v any, lo, hi int64) (int64, bool) {
	n, ok := v.(Num)
	if !ok {
		return 0, false
	}
	s := string(n)
	body := s
	if len(body) > 0 && body[0] == '-' {
		body = body[1:]
	}
	if body == "" || (body[0] == '0' && len(body) > 1) {
		return 0, false
	}
	for i := 0; i < len(body); i++ {
		if !digit(body[i]) {
			return 0, false
		}
	}
	x, err := strconv.ParseInt(s, 10, 64)
	if err != nil || x < lo || x > hi {
		return 0, false
	}
	return x, true
}

// Float is any JSON number as a float (only for settings of the driver, such as a heartbeat of 0.3 s).
func Float(v any) (float64, bool) {
	n, ok := v.(Num)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(string(n), 64)
	return f, err == nil
}

// Str is the value if it is text.
func Str(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

// Obj is the value if it is an object.
func Obj(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

// Truthy is Python's truth of a JSON value: false for null, false, 0, "", [] and {}.
func Truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case Num:
		f, _ := strconv.ParseFloat(string(x), 64)
		return f != 0
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}
