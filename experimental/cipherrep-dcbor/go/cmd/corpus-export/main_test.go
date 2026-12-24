package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExport(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Written as go test -fuzz writes them.
	write("a", "go test fuzz v1\n[]byte(\"\\x82\\x01\\xf6)\\n\\\"\")\n")
	write("b", "go test fuzz v1\n[]byte(\"\")\n")
	write("c", "go test fuzz v1\nstring(\"i0\")\n")
	var out strings.Builder
	if err := export([]string{dir}, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "8201f6290a22\n\n" {
		t.Fatalf("%q", got)
	}
	write("d", "not a corpus file\n")
	if err := export([]string{dir}, &out); err == nil {
		t.Fatal("accepted a foreign file")
	}
}
