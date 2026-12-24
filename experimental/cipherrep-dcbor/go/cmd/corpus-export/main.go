// Command corpus-export reads Go fuzz corpus files ("go test fuzz v1") and prints
// each []byte input as one line of lowercase hex, so that other implementations
// can replay a corpus. An empty input is an empty line. Files that hold another
// argument type, such as those of FuzzNotation, are skipped.
//
//	corpus-export FILE_OR_DIR...
package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func main() {
	if err := export(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "corpus-export:", err)
		os.Exit(1)
	}
}

func export(paths []string, w io.Writer) error {
	if len(paths) == 0 {
		return errors.New("usage: corpus-export FILE_OR_DIR...")
	}
	out := bufio.NewWriter(w)
	for _, root := range paths {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			header, rest, _ := strings.Cut(string(data), "\n")
			if header != "go test fuzz v1" {
				return fmt.Errorf("%s: not a Go fuzz corpus file", path)
			}
			literal, ok := strings.CutPrefix(strings.TrimSuffix(rest, "\n"), "[]byte(")
			if !ok {
				return nil
			}
			literal, ok = strings.CutSuffix(literal, ")")
			value, err := strconv.Unquote(literal)
			if !ok || err != nil {
				return fmt.Errorf("%s: bad []byte literal", path)
			}
			fmt.Fprintln(out, hex.EncodeToString([]byte(value)))
			return nil
		})
		if err != nil {
			return err
		}
	}
	return out.Flush()
}
