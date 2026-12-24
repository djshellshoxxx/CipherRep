package dcbor

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func FuzzDecode(f *testing.F) {
	for _, b := range seeds(f) {
		f.Add(b)
	}
	wide := limits(f, 65536, 32, 1024, 65536)
	narrow := limits(f, 16, 2, 3, 4)
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, l := range []Limits{wide, narrow} {
			v, err := Decode(b, l)
			if err != nil {
				var de *DecodeError
				if !errors.As(err, &de) || de.Offset < 0 || de.Offset > len(b) {
					t.Fatalf("%x: %v", b, err)
				}
			} else if out, err := Encode(v, l); err != nil || !bytes.Equal(out, b) {
				t.Fatalf("%x: encoded again as %x, %v", b, out, err)
			}
			_, err = DecodeClosedMap(b, l, []Value{Uint(1), Text("a")})
			var de *DecodeError
			if err != nil && (!errors.As(err, &de) || de.Offset < 0 || de.Offset > len(b)) {
				t.Fatalf("%x: closed map: %v", b, err)
			}
		}
	})
}

func FuzzNotation(f *testing.F) {
	for _, s := range []string{"i0", "i-18446744073709551616", "i18446744073709551616", "{ i1 [ T N ] t6b b00ff }", "{ b00 T }", "[ tff ]"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		v, err := ParseValue(text)
		if err != nil {
			var ne *NotationError
			var ee *EncodeError
			if !errors.As(err, &ne) && !errors.As(err, &ee) {
				t.Fatalf("%q: %v", text, err)
			}
			return
		}
		// Accepted notation has one spelling.
		if got, err := FormatValue(v); err != nil || got != text {
			t.Fatalf("%q: written as %q, %v", text, got, err)
		}
	})
}

// seeds returns the input bytes of every vector that has them.
func seeds(f *testing.F) [][]byte {
	paths, err := filepath.Glob("../vectors/*.json")
	if err != nil || len(paths) == 0 {
		f.Fatal("no vector files", err)
	}
	var out [][]byte
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		var file struct {
			Format string
			Cases  []struct{ Hex *string }
		}
		unmarshal(f, data, &file)
		for _, c := range file.Cases {
			if file.Format == vectorFormat && c.Hex != nil {
				out = append(out, mustHex(f, *c.Hex))
			}
		}
	}
	return out
}
