// Package dcbor is the Go codec of the CipherRep dCBOR experiment. It implements
// ../PROFILE.md and is experimental-unqualified: it is not a wire format and does
// not decide owner gate D4.
package dcbor

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"strconv"
	"unicode/utf8"
)

// Error codes of PROFILE.md.
const (
	InputTooLong     = "INPUT_TOO_LONG"
	Truncated        = "TRUNCATED"
	ReservedInfo     = "RESERVED_INFO"
	IndefiniteLength = "INDEFINITE_LENGTH"
	UnexpectedBreak  = "UNEXPECTED_BREAK"
	TagForbidden     = "TAG_FORBIDDEN"
	FloatForbidden   = "FLOAT_FORBIDDEN"
	SimpleForbidden  = "SIMPLE_FORBIDDEN"
	KeyTypeForbidden = "KEY_TYPE_FORBIDDEN"
	NonShortest      = "NON_SHORTEST"
	StringTooLong    = "STRING_TOO_LONG"
	InvalidUTF8      = "INVALID_UTF8"
	DepthExceeded    = "DEPTH_EXCEEDED"
	ContainerTooLong = "CONTAINER_TOO_LONG"
	DuplicateKey     = "DUPLICATE_KEY"
	UnsortedKeys     = "UNSORTED_KEYS"
	TrailingBytes    = "TRAILING_BYTES"
	NotAMap          = "NOT_A_MAP"
	UnknownKey       = "UNKNOWN_KEY"
	UnsupportedType  = "UNSUPPORTED_TYPE"
	IntOutOfRange    = "INT_OUT_OF_RANGE"
	OutputTooLong    = "OUTPUT_TOO_LONG"
)

// Value is one of Uint, Nint, Bytes, Text, Array, Map, Bool or Null.
type Value interface{ isValue() }

// Uint is an unsigned integer.
type Uint uint64

// Nint is the negative integer -1-n, where n is the stored number.
type Nint uint64

// Bytes is a byte string.
type Bytes []byte

// Text is a text string. Encode rejects one that is not valid UTF-8.
type Text string

// Array is an ordered list of items.
type Array []Value

// Entry is one key and value of a Map.
type Entry struct{ Key, Value Value }

// Map is a list of entries, so that order is stable and duplicates stay visible.
type Map []Entry

// Bool is false or true.
type Bool bool

// Null is the null value.
type Null struct{}

func (Uint) isValue()  {}
func (Nint) isValue()  {}
func (Bytes) isValue() {}
func (Text) isValue()  {}
func (Array) isValue() {}
func (Map) isValue()   {}
func (Bool) isValue()  {}
func (Null) isValue()  {}

// Limits are the four caller-chosen bounds. The zero value is not usable.
type Limits struct {
	maxInputLen, maxDepth, maxItems, maxStringLen int
	set                                           bool
}

const maxDepthCeiling = 128

// ErrLimits reports a setup error: a limit outside its legal values, or Limits
// not built by NewLimits.
var ErrLimits = errors.New("dcbor: limits missing or out of range")

// NewLimits checks and returns the limits. There are no defaults.
func NewLimits(maxInputLen, maxDepth, maxItems, maxStringLen int) (Limits, error) {
	for _, n := range []int{maxInputLen, maxDepth, maxItems, maxStringLen} {
		if n < 0 || n > math.MaxInt32 {
			return Limits{}, ErrLimits
		}
	}
	if maxDepth > maxDepthCeiling {
		return Limits{}, ErrLimits
	}
	return Limits{maxInputLen, maxDepth, maxItems, maxStringLen, true}, nil
}

// DecodeError is a rejected input. Offset counts bytes from the start of the input.
type DecodeError struct {
	Code   string
	Offset int
}

func (e *DecodeError) Error() string {
	return "dcbor: " + e.Code + " at offset " + strconv.Itoa(e.Offset)
}

// EncodeError is a rejected value.
type EncodeError struct{ Code string }

func (e *EncodeError) Error() string { return "dcbor: " + e.Code }

type decoder struct {
	b   []byte
	pos int
	l   Limits
	// Offsets of the keys of a top-level map, in input order.
	topKeys []int
}

// Containers grow by appending from this capacity, so that nested heads with
// large counts do not each reserve memory for their whole count.
const preallocate = 16

func fail(code string, at int) (Value, error) { return nil, &DecodeError{code, at} }

func (d *decoder) item(depth int, isKey bool) (Value, error) {
	at := d.pos
	if at >= len(d.b) {
		return fail(Truncated, at)
	}
	mt, ai := d.b[at]>>5, d.b[at]&0x1f
	switch {
	case ai >= 28 && ai <= 30, ai == 31 && (mt == 0 || mt == 1 || mt == 6):
		return fail(ReservedInfo, at)
	case ai == 31 && mt == 7:
		return fail(UnexpectedBreak, at)
	case ai == 31:
		return fail(IndefiniteLength, at)
	case mt == 6:
		return fail(TagForbidden, at)
	case mt == 7 && ai >= 25 && ai <= 27:
		return fail(FloatForbidden, at)
	case mt == 7 && (ai < 20 || ai > 22):
		return fail(SimpleForbidden, at)
	}
	if isKey && mt != 0 && mt != 1 && mt != 3 {
		return fail(KeyTypeForbidden, at)
	}
	d.pos = at + 1
	if mt == 7 {
		if ai == 22 {
			return Null{}, nil
		}
		return Bool(ai == 21), nil
	}

	n := uint64(ai)
	if ai >= 24 {
		size := 1 << (ai - 24)
		if len(d.b)-d.pos < size {
			return fail(Truncated, at)
		}
		var buf [8]byte
		copy(buf[8-size:], d.b[d.pos:d.pos+size])
		n = binary.BigEndian.Uint64(buf[:])
		d.pos += size
		if n < 24 || (size > 1 && n>>(4*size) == 0) {
			return fail(NonShortest, at)
		}
	}
	left := uint64(len(d.b) - d.pos)

	switch mt {
	case 0:
		return Uint(n), nil
	case 1:
		return Nint(n), nil
	case 2, 3:
		if n > uint64(d.l.maxStringLen) {
			return fail(StringTooLong, at)
		}
		if n > left {
			return fail(Truncated, at)
		}
		content := d.b[d.pos : d.pos+int(n)]
		d.pos += int(n)
		if mt == 2 {
			return Bytes(append([]byte{}, content...)), nil
		}
		if !utf8.Valid(content) {
			return fail(InvalidUTF8, at)
		}
		return Text(content), nil
	}

	depth++
	if depth > d.l.maxDepth {
		return fail(DepthExceeded, at)
	}
	if n > uint64(d.l.maxItems) {
		return fail(ContainerTooLong, at)
	}
	if mt == 4 {
		if n > left {
			return fail(Truncated, at)
		}
		items := make(Array, 0, min(int(n), preallocate))
		for range int(n) {
			v, err := d.item(depth, false)
			if err != nil {
				return nil, err
			}
			items = append(items, v)
		}
		return items, nil
	}
	if n > left/2 { // 2n > left, without the doubling
		return fail(Truncated, at)
	}
	entries := make(Map, 0, min(int(n), preallocate))
	var previous []byte
	for i := range int(n) {
		start := d.pos
		key, err := d.item(depth, true)
		if err != nil {
			return nil, err
		}
		encoded := d.b[start:d.pos]
		if i > 0 {
			switch c := bytes.Compare(encoded, previous); {
			case c == 0:
				return fail(DuplicateKey, start)
			case c < 0:
				return fail(UnsortedKeys, start)
			}
		}
		previous = encoded
		if depth == 1 {
			d.topKeys = append(d.topKeys, start)
		}
		v, err := d.item(depth, false)
		if err != nil {
			return nil, err
		}
		entries = append(entries, Entry{key, v})
	}
	return entries, nil
}

func (d *decoder) run() (Value, error) {
	if !d.l.set {
		return nil, ErrLimits
	}
	if len(d.b) > d.l.maxInputLen {
		return fail(InputTooLong, 0)
	}
	v, err := d.item(0, false)
	if err != nil {
		return nil, err
	}
	if d.pos < len(d.b) {
		return fail(TrailingBytes, d.pos)
	}
	return v, nil
}

// Decode returns the value of exactly one encoded item, or a *DecodeError.
// The result does not share memory with b.
func Decode(b []byte, l Limits) (Value, error) {
	d := decoder{b: b, l: l}
	return d.run()
}

// DecodeClosedMap decodes a top-level map whose keys must all be in allowed.
// An element of allowed that is not Uint, Nint or valid UTF-8 Text is a setup error.
func DecodeClosedMap(b []byte, l Limits, allowed []Value) (Map, error) {
	set := make(map[Value]bool, len(allowed))
	for _, k := range allowed {
		switch x := k.(type) {
		case Uint, Nint:
			set[x] = true
		case Text:
			if !utf8.ValidString(string(x)) {
				return nil, errors.New("dcbor: allowed text key is not valid UTF-8")
			}
			set[x] = true
		default:
			return nil, errors.New("dcbor: allowed keys must be integers or texts")
		}
	}
	d := decoder{b: b, l: l}
	v, err := d.run()
	if err != nil {
		return nil, err
	}
	m, ok := v.(Map)
	if !ok {
		return nil, &DecodeError{NotAMap, 0}
	}
	for i, e := range m {
		if !set[e.Key] {
			return nil, &DecodeError{UnknownKey, d.topKeys[i]}
		}
	}
	return m, nil
}

// Encode returns the deterministic encoding of v, or an *EncodeError. Map
// entries may be given in any order.
func Encode(v Value, l Limits) ([]byte, error) {
	if !l.set {
		return nil, ErrLimits
	}
	out, err := appendValue(nil, v, 0, l)
	if err != nil {
		return nil, err
	}
	if len(out) > l.maxInputLen {
		return nil, &EncodeError{OutputTooLong}
	}
	return out, nil
}

func appendHead(out []byte, mt byte, n uint64) []byte {
	mt <<= 5
	switch {
	case n < 24:
		return append(out, mt|byte(n))
	case n <= math.MaxUint8:
		return append(out, mt|24, byte(n))
	case n <= math.MaxUint16:
		return binary.BigEndian.AppendUint16(append(out, mt|25), uint16(n))
	case n <= math.MaxUint32:
		return binary.BigEndian.AppendUint32(append(out, mt|26), uint32(n))
	}
	return binary.BigEndian.AppendUint64(append(out, mt|27), n)
}

func appendValue(out []byte, v Value, depth int, l Limits) ([]byte, error) {
	reject := func(code string) ([]byte, error) { return nil, &EncodeError{code} }
	switch x := v.(type) {
	case Uint:
		return appendHead(out, 0, uint64(x)), nil
	case Nint:
		return appendHead(out, 1, uint64(x)), nil
	case Bytes:
		if len(x) > l.maxStringLen {
			return reject(StringTooLong)
		}
		return append(appendHead(out, 2, uint64(len(x))), x...), nil
	case Text:
		if !utf8.ValidString(string(x)) {
			return reject(InvalidUTF8)
		}
		if len(x) > l.maxStringLen {
			return reject(StringTooLong)
		}
		return append(appendHead(out, 3, uint64(len(x))), x...), nil
	case Bool:
		if x {
			return append(out, 0xf5), nil
		}
		return append(out, 0xf4), nil
	case Null:
		return append(out, 0xf6), nil
	case Array:
		if depth+1 > l.maxDepth {
			return reject(DepthExceeded)
		}
		if len(x) > l.maxItems {
			return reject(ContainerTooLong)
		}
		out = appendHead(out, 4, uint64(len(x)))
		for _, item := range x {
			var err error
			if out, err = appendValue(out, item, depth+1, l); err != nil {
				return nil, err
			}
		}
		return out, nil
	case Map:
		return appendMap(out, x, depth+1, l)
	}
	// nil, pointers to the types above and types that embed Value.
	return reject(UnsupportedType)
}

func appendMap(out []byte, m Map, depth int, l Limits) ([]byte, error) {
	if depth > l.maxDepth {
		return nil, &EncodeError{DepthExceeded}
	}
	if len(m) > l.maxItems {
		return nil, &EncodeError{ContainerTooLong}
	}
	out = appendHead(out, 5, uint64(len(m)))
	// Entries are appended in the order given, then rearranged by key bytes.
	type span struct{ start, keyEnd, end int }
	body := len(out)
	var spans []span
	for _, e := range m {
		switch e.Key.(type) {
		case Bytes, Array, Map, Bool, Null:
			return nil, &EncodeError{KeyTypeForbidden}
		}
		s := span{start: len(out)}
		var err error
		if out, err = appendValue(out, e.Key, depth, l); err != nil {
			return nil, err
		}
		s.keyEnd = len(out)
		if out, err = appendValue(out, e.Value, depth, l); err != nil {
			return nil, err
		}
		s.end = len(out)
		spans = append(spans, s)
	}
	given := slices.Clone(out[body:])
	key := func(s span) []byte { return given[s.start-body : s.keyEnd-body] }
	slices.SortFunc(spans, func(a, b span) int { return bytes.Compare(key(a), key(b)) })
	out = out[:body]
	for i, s := range spans {
		if i > 0 && bytes.Equal(key(s), key(spans[i-1])) {
			return nil, &EncodeError{DuplicateKey}
		}
		out = append(out, given[s.start-body:s.end-body]...)
	}
	return out, nil
}
