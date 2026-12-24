package main

import (
	"runtime"
	"strings"
	"testing"
)

var flags = []string{"--max-string-len", "4", "--max-items", "3", "--max-depth", "2", "--max-input-len", "16"}

func TestReplies(t *testing.T) {
	requests := []string{
		"D\t8201f6", "D\t1800", "D\t", "E\t{ i2 T i1 F }", "E\t{ i1 T i1 F }", "E\ti18446744073709551616",
		"K\t[ i1 ]\ta10100", "K\t[ ]\ta10100", "S\t", "V",
	}
	want := []string{
		"OK\t[ i1 N ]\t8201f6", "ERR\tNON_SHORTEST\t0", "ERR\tTRUNCATED\t0", "OK\ta201f402f5",
		"ERR\tDUPLICATE_KEY\t-", "ERR\tINT_OUT_OF_RANGE\t-", "OK", "ERR\tUNKNOWN_KEY\t1",
		"OK\te3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"OK\tgo\t" + runtime.Version(),
	}
	var out, errs strings.Builder
	// The last line has no LF.
	if status := run(flags, strings.NewReader(strings.Join(requests, "\n")), &out, &errs); status != 0 {
		t.Fatal(status, errs.String())
	}
	if got := out.String(); got != strings.Join(want, "\n")+"\n" {
		t.Fatalf("%q", got)
	}
}

func TestExitCodes(t *testing.T) {
	for _, input := range []string{
		"\n", "V\r\n", "D\t00\r\n", "D\t0\n", "D\tAB\n", "D 00\n", "D\t00\t00\n", "X\n", "V\t\n",
		"E\ti18446744073709551616 x\n", "K\t[ b ]\ta0\n", "K\ti1\ta0\n",
	} {
		var out, errs strings.Builder
		if status := run(flags, strings.NewReader(input), &out, &errs); status != 2 || errs.Len() == 0 {
			t.Errorf("%q: status %d", input, status)
		}
	}
	var out, errs strings.Builder
	if status := run(flags, strings.NewReader(""), &out, &errs); status != 0 || out.Len() != 0 {
		t.Errorf("empty input: %d %q", status, out.String())
	}
	with := func(i int, s string) []string {
		args := append([]string{}, flags...)
		args[i] = s
		return args
	}
	for _, args := range [][]string{
		nil, flags[:6], with(0, "--max-items"), with(0, "--other"), with(1, "04"), with(1, "+4"),
		with(1, "-0"), with(1, "-1"), with(1, "2147483648"), with(5, "129"),
		append(append([]string{}, flags...), "--max-depth", "2"),
	} {
		if status := run(args, strings.NewReader(""), &out, &errs); status != 2 {
			t.Errorf("%v: status %d", args, status)
		}
	}
}
