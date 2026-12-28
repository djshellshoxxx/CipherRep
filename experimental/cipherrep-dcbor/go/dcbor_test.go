package dcbor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const vectorFormat = "cipherrep.exp.dcbor.vectors.v0"

type vectorCase struct {
	ID, Op, Value, Hex, SHA256, Error, Allowed string
	Offset                                     int
	hasError                                   bool
}

type vectorFile struct {
	name   string
	limits Limits
	cases  []vectorCase
}

func checkMembers(t *testing.T, where string, got map[string]json.RawMessage, required, optional []string) {
	t.Helper()
	for _, name := range required {
		if _, ok := got[name]; !ok {
			t.Fatalf("%s: missing member %q", where, name)
		}
	}
	for name := range got {
		if !slices.Contains(required, name) && !slices.Contains(optional, name) {
			t.Fatalf("%s: unknown member %q", where, name)
		}
	}
}

func unmarshal(t testing.TB, data []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

// loadVectors reads every file of the vector format in ../vectors.
func loadVectors(t *testing.T) []vectorFile {
	t.Helper()
	paths, err := filepath.Glob("../vectors/*.json")
	if err != nil {
		t.Fatal(err)
	}
	var files []vectorFile
	seenIDs := map[string]bool{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var top map[string]json.RawMessage
		unmarshal(t, data, &top)
		var format string
		unmarshal(t, top["format"], &format)
		if format != vectorFormat {
			t.Logf("%s: other format %q, not read", path, format)
			continue
		}
		checkMembers(t, path, top, []string{"format", "status", "limits", "cases"}, nil)
		var limits map[string]int
		unmarshal(t, top["limits"], &limits)
		names := []string{"max_input_len", "max_depth", "max_items", "max_string_len"}
		if len(limits) != len(names) {
			t.Fatalf("%s: limits %v", path, limits)
		}
		for _, name := range names {
			if _, ok := limits[name]; !ok {
				t.Fatalf("%s: missing limit %s", path, name)
			}
		}
		l, err := NewLimits(limits[names[0]], limits[names[1]], limits[names[2]], limits[names[3]])
		if err != nil {
			t.Fatal(err)
		}
		f := vectorFile{name: filepath.Base(path), limits: l}
		var cases []map[string]json.RawMessage
		unmarshal(t, top["cases"], &cases)
		for _, raw := range cases {
			var c vectorCase
			unmarshal(t, raw["id"], &c.ID)
			if seenIDs[c.ID] {
				t.Fatalf("%s: duplicate case id %q", path, c.ID)
			}
			seenIDs[c.ID] = true
			unmarshal(t, raw["op"], &c.Op)
			required := []string{"id", "source", "op"}
			optional := []string{"diag"}
			switch c.Op {
			case "roundtrip":
				required = append(required, "value", "hex", "sha256")
			case "encode":
				required = append(required, "value", "hex")
			case "decode-error":
				required = append(required, "hex", "error", "offset", "rfc_class")
			case "encode-error":
				required = append(required, "value", "error")
			case "closed-map":
				required = append(required, "allowed", "hex")
				if _, ok := raw["error"]; ok {
					required = append(required, "error", "offset")
				}
			default:
				t.Fatalf("%s: unknown op %q", c.ID, c.Op)
			}
			checkMembers(t, c.ID, raw, required, optional)
			for name, target := range map[string]any{
				"value": &c.Value, "hex": &c.Hex, "sha256": &c.SHA256,
				"error": &c.Error, "offset": &c.Offset, "allowed": &c.Allowed,
			} {
				if m, ok := raw[name]; ok {
					unmarshal(t, m, target)
				}
			}
			_, c.hasError = raw["error"]
			f.cases = append(f.cases, c)
		}
		if len(f.cases) == 0 {
			t.Fatalf("%s: vector file has no cases", path)
		}
		files = append(files, f)
	}
	found := map[string]bool{}
	for _, f := range files {
		found[f.name] = true
	}
	for _, name := range []string{
		"negative-dr0006.json", "rfc8949-appendix-a.json", "rfc8949-appendix-f1.json",
		"rfc8949-section-4.2.json", "synthetic-boundaries.json", "synthetic-records.json",
		"synthetic-small-limits.json",
	} {
		if !found[name] {
			t.Fatalf("vector file %s was not read", name)
		}
	}
	return files
}

// code gives the code and offset of a codec error, offset -1 for encode errors.
func code(err error) (string, int) {
	var de *DecodeError
	if errors.As(err, &de) {
		return de.Code, de.Offset
	}
	var ee *EncodeError
	if errors.As(err, &ee) {
		return ee.Code, -1
	}
	if err != nil {
		return err.Error(), -1
	}
	return "", -1
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := ParseHex(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func encodeText(t *testing.T, text string, l Limits) ([]byte, error) {
	t.Helper()
	v, err := ParseValue(text)
	var ne *NotationError
	if errors.As(err, &ne) {
		t.Fatalf("%q: %v", text, err)
	}
	if err != nil {
		return nil, err
	}
	return Encode(v, l)
}

func TestVectors(t *testing.T) {
	for _, f := range loadVectors(t) {
		t.Run(f.name, func(t *testing.T) {
			for _, c := range f.cases {
				switch c.Op {
				case "roundtrip":
					b := mustHex(t, c.Hex)
					v, err := Decode(b, f.limits)
					if err != nil {
						t.Errorf("%s: decode: %v", c.ID, err)
						continue
					}
					if text, err := FormatValue(v); err != nil || text != c.Value {
						t.Errorf("%s: value %q, %v", c.ID, text, err)
					}
					out, err := encodeText(t, c.Value, f.limits)
					if err != nil || !bytes.Equal(out, b) {
						t.Errorf("%s: encode %x, %v", c.ID, out, err)
					}
					if digest := sha256.Sum256(out); hex.EncodeToString(digest[:]) != c.SHA256 {
						t.Errorf("%s: sha256 %x", c.ID, digest)
					}
				case "encode":
					out, err := encodeText(t, c.Value, f.limits)
					if err != nil || hex.EncodeToString(out) != c.Hex {
						t.Errorf("%s: encode %x, %v", c.ID, out, err)
					}
				case "decode-error":
					_, err := Decode(mustHex(t, c.Hex), f.limits)
					if got, at := code(err); got != c.Error || at != c.Offset {
						t.Errorf("%s: got %s at %d", c.ID, got, at)
					}
				case "encode-error":
					_, err := encodeText(t, c.Value, f.limits)
					if got, _ := code(err); got != c.Error {
						t.Errorf("%s: got %q", c.ID, got)
					}
				case "closed-map":
					keys, err := ParseKeys(c.Allowed)
					if err != nil {
						t.Fatalf("%s: %v", c.ID, err)
					}
					_, err = DecodeClosedMap(mustHex(t, c.Hex), f.limits, keys)
					got, at := code(err)
					if c.hasError && (got != c.Error || at != c.Offset) || !c.hasError && err != nil {
						t.Errorf("%s: got %s at %d", c.ID, got, at)
					}
				}
			}
		})
	}
}

func limits(t testing.TB, inputLen, depth, items, stringLen int) Limits {
	t.Helper()
	l, err := NewLimits(inputLen, depth, items, stringLen)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestLimitsSetup(t *testing.T) {
	limits(t, 0, 0, 0, 0)
	limits(t, math.MaxInt32, 128, math.MaxInt32, math.MaxInt32)
	for _, n := range [][4]int{{-1, 0, 0, 0}, {0, -1, 0, 0}, {0, 0, -1, 0}, {0, 0, 0, -1}, {0, 129, 0, 0}} {
		if _, err := NewLimits(n[0], n[1], n[2], n[3]); err != ErrLimits {
			t.Errorf("%v: %v", n, err)
		}
	}
	if _, err := Decode([]byte{0}, Limits{}); err != ErrLimits {
		t.Errorf("decode: %v", err)
	}
	if _, err := DecodeClosedMap([]byte{0xa0}, Limits{}, nil); err != ErrLimits {
		t.Errorf("closed map: %v", err)
	}
	if _, err := Encode(Uint(0), Limits{}); err != ErrLimits {
		t.Errorf("encode: %v", err)
	}
}

// A count of 2^64-1 must not wrap when it is narrowed or doubled.
func TestHugeCounts(t *testing.T) {
	l := limits(t, 64, 4, math.MaxInt32, 64)
	for _, input := range []string{"9bffffffffffffffff", "bbffffffffffffffff", "bb8000000000000000"} {
		_, err := Decode(mustHex(t, input), l)
		if got, at := code(err); got != ContainerTooLong || at != 0 {
			t.Errorf("%s: %s at %d", input, got, at)
		}
	}
	for _, input := range []string{"5bffffffffffffffff", "7bffffffffffffffff"} {
		_, err := Decode(mustHex(t, input), l)
		if got, _ := code(err); got != StringTooLong {
			t.Errorf("%s: %s", input, got)
		}
	}
	_, err := Decode(mustHex(t, "ba7fffffff00"), l)
	if got, _ := code(err); got != Truncated {
		t.Errorf("map of 2^31-1 pairs: %s", got)
	}
}

type outside struct{ Value }

// Values that the notation cannot express.
func TestEncodeNativeValues(t *testing.T) {
	l := limits(t, 64, 4, 8, 4)
	pointer := Uint(1)
	for name, c := range map[string]struct {
		v    Value
		want string
	}{
		"nil":              {nil, UnsupportedType},
		"pointer":          {&pointer, UnsupportedType},
		"embedded":         {outside{}, UnsupportedType},
		"nil in array":     {Array{nil}, UnsupportedType},
		"nil map key":      {Map{{nil, Null{}}}, UnsupportedType},
		"nil map value":    {Map{{Uint(0), nil}}, UnsupportedType},
		"invalid text":     {Text("\xff"), InvalidUTF8},
		"surrogate":        {Text("\xed\xa0\x80"), InvalidUTF8},
		"invalid and long": {Text("aaaa\xff"), InvalidUTF8},
		"key before value": {Map{{Array{nil}, nil}}, KeyTypeForbidden},
	} {
		_, err := Encode(c.v, l)
		if got, _ := code(err); got != c.want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestClosedMapAllowedKeys(t *testing.T) {
	l := limits(t, 64, 4, 8, 8)
	input := mustHex(t, "a10102")
	if _, err := DecodeClosedMap(input, l, []Value{Uint(1), Uint(math.MaxUint64), Nint(math.MaxUint64), Text("ok")}); err != nil {
		t.Fatalf("valid allowed keys rejected: %v", err)
	}
	for name, bad := range map[string]Value{
		"nil":            nil,
		"bool":           Bool(true),
		"null":           Null{},
		"bytes":          Bytes{},
		"array":          Array{},
		"map":            Map{},
		"embedded":       outside{},
		"invalid utf8":   Text("\xff"),
		"surrogate utf8": Text("\xed\xa0\x80"),
		"truncated utf8": Text("a\xc3"),
	} {
		_, err := DecodeClosedMap(input, l, []Value{bad})
		if err == nil {
			t.Errorf("%s: expected setup error, got nil", name)
			continue
		}
		var de *DecodeError
		var ee *EncodeError
		if errors.As(err, &de) || errors.As(err, &ee) {
			t.Errorf("%s: expected setup error, got codec error %v", name, err)
		}
	}
}

func TestShuffledEntriesGiveOneEncoding(t *testing.T) {
	l := limits(t, 64, 4, 8, 8)
	entries := Map{{Uint(1), Bool(true)}, {Uint(24), Map{{Text("b"), Uint(1)}, {Text("a"), Uint(2)}}}, {Nint(0), Null{}}, {Text("z"), Bytes{}}}
	want, err := Encode(entries, l)
	if err != nil {
		t.Fatal(err)
	}
	for range len(entries) {
		entries = append(entries[1:], entries[0])
		for _, m := range []Map{entries, slices.Clone(entries)} {
			slices.Reverse(m)
			got, err := Encode(m, l)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%x, %v", got, err)
			}
		}
	}
}

func TestDecodedBytesDoNotShareInput(t *testing.T) {
	input := []byte{0x82, 0x41, 0x01, 0x61, 'a'}
	v, err := Decode(input, limits(t, 8, 1, 2, 1))
	if err != nil {
		t.Fatal(err)
	}
	clear(input)
	if text, _ := FormatValue(v); text != "[ b01 t61 ]" {
		t.Fatal(text)
	}
}

func TestNotationSyntax(t *testing.T) {
	nested := func(n int) string { return strings.Repeat("[ ", n) + "i0" + strings.Repeat(" ]", n) }
	if _, err := ParseValue(nested(256)); err != nil {
		t.Errorf("256 levels: %v", err)
	}
	malformed := []string{
		"", " i0", "i0 ", "i0  i0", "i0 i0", "i", "i-0", "i01", "i+1", "i1a", "i١", "b0", "bAA", "tz0", "x",
		"[", "]", "[ }", "{ i0 }", "[i0]", "[ ] ]", nested(257),
		// Malformed text wins over an earlier conversion error.
		"[ i18446744073709551616 x ]", "{ b00 T", "[ tff i01 ]",
	}
	for _, text := range malformed {
		_, err := ParseValue(text)
		var ne *NotationError
		if !errors.As(err, &ne) {
			t.Errorf("%.40q: %v", text, err)
		}
	}
	converted := map[string]string{
		"i" + strings.Repeat("9", 5000):  IntOutOfRange,
		"i-" + strings.Repeat("9", 5000): IntOutOfRange,
		// The key is judged at its first token, before what is inside it.
		"{ [ i18446744073709551616 ] T }": KeyTypeForbidden,
		"{ i0 T tff T }":                  InvalidUTF8,
	}
	for _, text := range slices.Sorted(maps.Keys(converted)) {
		_, err := ParseValue(text)
		if got, _ := code(err); got != converted[text] {
			t.Errorf("%.40q: %q", text, got)
		}
	}
	for _, text := range []string{"i18446744073709551615", "i-18446744073709551616", "{ i-1 { } t [ ] }"} {
		v, err := ParseValue(text)
		if err != nil {
			t.Errorf("%q: %v", text, err)
			continue
		}
		if got, err := FormatValue(v); err != nil || got != text {
			t.Errorf("%q: %q, %v", text, got, err)
		}
	}
	for _, text := range []string{"i0", "[ T ]", "[ b ]", "[ [ ] ]", "[ i18446744073709551616 ]", "[ tff ]"} {
		if _, err := ParseKeys(text); err == nil {
			t.Errorf("keys %q accepted", text)
		}
	}
}
