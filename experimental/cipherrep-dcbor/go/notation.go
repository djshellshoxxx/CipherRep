package dcbor

import (
	"encoding/hex"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The value notation of PROFILE.md.

const (
	maxNotationNesting = 256
	// The magnitude of the lowest integer, which does not fit in a uint64.
	twoTo64 = "18446744073709551616"
)

// NotationError is malformed notation or hex. It is a setup error and has no code.
type NotationError struct{ Reason string }

func (e *NotationError) Error() string { return "dcbor: malformed: " + e.Reason }

// ParseHex reads lowercase hex. The empty string is zero bytes.
func ParseHex(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || s != strings.ToLower(s) {
		return nil, &NotationError{"hex"}
	}
	return b, nil
}

func isNumber(s string) bool {
	if s == "0" {
		return true
	}
	s = strings.TrimPrefix(s, "-")
	if s == "" || s[0] == '0' {
		return false
	}
	return strings.Trim(s, "0123456789") == ""
}

// checkSyntax accepts exactly one complete value.
func checkSyntax(tokens []string) error {
	type frame struct {
		close string
		count int
	}
	stack := []frame{{}}
	for _, t := range tokens {
		top := &stack[len(stack)-1]
		if t == "]" || t == "}" {
			if t != top.close || (t == "}" && top.count%2 != 0) {
				return &NotationError{"bracket or map key without a value"}
			}
			stack = stack[:len(stack)-1]
			continue
		}
		top.count++
		switch {
		case t == "[" || t == "{":
			if len(stack) > maxNotationNesting {
				return &NotationError{"nested too deeply"}
			}
			closing := "]"
			if t == "{" {
				closing = "}"
			}
			stack = append(stack, frame{close: closing})
		case t == "T" || t == "F" || t == "N":
		case strings.HasPrefix(t, "i") && isNumber(t[1:]):
		case strings.HasPrefix(t, "b") || strings.HasPrefix(t, "t"):
			if _, err := ParseHex(t[1:]); err != nil {
				return err
			}
		default:
			return &NotationError{"unknown token"}
		}
	}
	if len(stack) != 1 || stack[0].count != 1 {
		return &NotationError{"not exactly one value"}
	}
	return nil
}

func convertInt(s string) (Value, error) {
	digits, negative := strings.CutPrefix(s, "-")
	if negative && digits == twoTo64 {
		return Nint(math.MaxUint64), nil
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil { // the syntax is already checked, so only the range can fail
		return nil, &EncodeError{IntOutOfRange}
	}
	if negative {
		return Nint(n - 1), nil
	}
	return Uint(n), nil
}

// ParseValue reads a value. It returns a *NotationError for malformed text,
// wherever it stands, and otherwise an *EncodeError for the first token that
// cannot be converted.
func ParseValue(text string) (Value, error) {
	tokens := strings.Split(text, " ")
	if err := checkSyntax(tokens); err != nil {
		return nil, err
	}
	type frame struct {
		isMap bool
		items []Value
	}
	stack := []frame{{}}
	for _, t := range tokens {
		top := &stack[len(stack)-1]
		if t != "}" && top.isMap && len(top.items)%2 == 0 && t[0] != 'i' && t[0] != 't' {
			return nil, &EncodeError{KeyTypeForbidden}
		}
		var v Value
		var err error
		switch t[0] {
		case '[', '{':
			stack = append(stack, frame{isMap: t == "{"})
			continue
		case ']':
			v = append(Array{}, top.items...)
			stack = stack[:len(stack)-1]
		case '}':
			m := make(Map, 0, len(top.items)/2)
			for i := 0; i < len(top.items); i += 2 {
				m = append(m, Entry{top.items[i], top.items[i+1]})
			}
			v = m
			stack = stack[:len(stack)-1]
		case 'T', 'F':
			v = Bool(t == "T")
		case 'N':
			v = Null{}
		case 'i':
			v, err = convertInt(t[1:])
		default:
			var b []byte
			b, err = ParseHex(t[1:])
			if t[0] == 'b' {
				v = Bytes(b)
			} else if utf8.Valid(b) {
				v = Text(b)
			} else {
				err = &EncodeError{InvalidUTF8}
			}
		}
		if err != nil {
			return nil, err
		}
		parent := &stack[len(stack)-1]
		parent.items = append(parent.items, v)
	}
	return stack[0].items[0], nil
}

// ParseKeys reads an array of integers and texts, as used for closed maps.
// Anything else is malformed.
func ParseKeys(text string) ([]Value, error) {
	v, err := ParseValue(text)
	if err == nil {
		if keys, ok := v.(Array); ok {
			for _, k := range keys {
				switch k.(type) {
				case Uint, Nint, Text:
				default:
					return nil, &NotationError{"key array"}
				}
			}
			return keys, nil
		}
	}
	return nil, &NotationError{"key array"}
}

// FormatValue writes v in the notation, map entries in the order held. It is
// meant for values from Decode or ParseValue.
func FormatValue(v Value) (string, error) {
	var tokens []string
	var walk func(Value) bool
	walk = func(v Value) bool {
		switch x := v.(type) {
		case Uint:
			tokens = append(tokens, "i"+strconv.FormatUint(uint64(x), 10))
		case Nint:
			magnitude := twoTo64
			if uint64(x) != math.MaxUint64 {
				magnitude = strconv.FormatUint(uint64(x)+1, 10)
			}
			tokens = append(tokens, "i-"+magnitude)
		case Bytes:
			tokens = append(tokens, "b"+hex.EncodeToString(x))
		case Text:
			tokens = append(tokens, "t"+hex.EncodeToString([]byte(x)))
		case Bool:
			if x {
				tokens = append(tokens, "T")
			} else {
				tokens = append(tokens, "F")
			}
		case Null:
			tokens = append(tokens, "N")
		case Array:
			tokens = append(tokens, "[")
			for _, item := range x {
				if !walk(item) {
					return false
				}
			}
			tokens = append(tokens, "]")
		case Map:
			tokens = append(tokens, "{")
			for _, e := range x {
				if !walk(e.Key) || !walk(e.Value) {
					return false
				}
			}
			tokens = append(tokens, "}")
		default:
			return false
		}
		return true
	}
	if !walk(v) {
		return "", &EncodeError{UnsupportedType}
	}
	return strings.Join(tokens, " "), nil
}
