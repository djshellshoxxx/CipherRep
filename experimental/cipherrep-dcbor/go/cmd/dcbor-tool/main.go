// Command dcbor-tool is the line tool of ../../../PROFILE.md.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"

	dcbor "github.com/djshellshoxxx/CipherRep/experimental/cipherrep-dcbor/go"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func parseFlags(args []string) (dcbor.Limits, error) {
	names := []string{"--max-input-len", "--max-depth", "--max-items", "--max-string-len"}
	values := map[string]int{}
	bad := errors.New("need each of " + strings.Join(names, " N, ") + " N exactly once")
	if len(args) != 2*len(names) {
		return dcbor.Limits{}, bad
	}
	for i := 0; i < len(args); i += 2 {
		n, err := strconv.Atoi(args[i+1])
		// Itoa gives back only the plain form, so "+1" and "01" are rejected.
		if err != nil || strconv.Itoa(n) != args[i+1] {
			return dcbor.Limits{}, bad
		}
		values[args[i]] = n
	}
	for _, name := range names {
		if _, ok := values[name]; !ok {
			return dcbor.Limits{}, bad
		}
	}
	return dcbor.NewLimits(values[names[0]], values[names[1]], values[names[2]], values[names[3]])
}

// errorReply turns a codec error into a reply. Any other error is malformed input.
func errorReply(err error) (string, error) {
	var de *dcbor.DecodeError
	if errors.As(err, &de) {
		return "ERR\t" + de.Code + "\t" + strconv.Itoa(de.Offset), nil
	}
	var ee *dcbor.EncodeError
	if errors.As(err, &ee) {
		return "ERR\t" + ee.Code + "\t-", nil
	}
	return "", err
}

func reply(line string, l dcbor.Limits) (string, error) {
	f := strings.Split(line, "\t")
	switch {
	case f[0] == "D" && len(f) == 2:
		b, err := dcbor.ParseHex(f[1])
		if err != nil {
			return "", err
		}
		v, err := dcbor.Decode(b, l)
		if err != nil {
			return errorReply(err)
		}
		text, err := dcbor.FormatValue(v)
		if err != nil {
			return "", err
		}
		again, err := dcbor.Encode(v, l)
		if err != nil {
			return errorReply(err)
		}
		return "OK\t" + text + "\t" + hex.EncodeToString(again), nil
	case f[0] == "E" && len(f) == 2:
		v, err := dcbor.ParseValue(f[1])
		if err != nil {
			return errorReply(err)
		}
		b, err := dcbor.Encode(v, l)
		if err != nil {
			return errorReply(err)
		}
		return "OK\t" + hex.EncodeToString(b), nil
	case f[0] == "K" && len(f) == 3:
		keys, err := dcbor.ParseKeys(f[1])
		if err != nil {
			return "", err
		}
		b, err := dcbor.ParseHex(f[2])
		if err != nil {
			return "", err
		}
		if _, err := dcbor.DecodeClosedMap(b, l, keys); err != nil {
			return errorReply(err)
		}
		return "OK", nil
	case f[0] == "S" && len(f) == 2:
		b, err := dcbor.ParseHex(f[1])
		if err != nil {
			return "", err
		}
		digest := sha256.Sum256(b)
		return "OK\t" + hex.EncodeToString(digest[:]), nil
	case line == "V":
		version := runtime.Version()
		if version == "" || strings.ContainsFunc(version, func(r rune) bool { return r < ' ' || r > '~' }) {
			version = "-"
		}
		return "OK\tgo\t" + version, nil
	}
	return "", errors.New("unknown or incomplete request")
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	l, err := parseFlags(args)
	if err != nil {
		fmt.Fprintln(stderr, "dcbor-tool:", err)
		return 2
	}
	in := bufio.NewReader(stdin)
	out := bufio.NewWriter(stdout)
	for number := 1; ; number++ {
		line, readErr := in.ReadString('\n')
		if readErr != nil && readErr != io.EOF {
			fmt.Fprintln(stderr, "dcbor-tool: read:", readErr)
			return 1
		}
		if line != "" {
			answer, err := reply(strings.TrimSuffix(line, "\n"), l)
			if err != nil {
				out.Flush()
				fmt.Fprintf(stderr, "dcbor-tool: line %d: %v\n", number, err)
				return 2
			}
			fmt.Fprintln(out, answer)
		}
		// Flush before a read that could block, so a caller can converse.
		if readErr == io.EOF || in.Buffered() == 0 {
			if err := out.Flush(); err != nil {
				fmt.Fprintln(stderr, "dcbor-tool: write:", err)
				return 1
			}
		}
		if readErr == io.EOF {
			return 0
		}
	}
}
