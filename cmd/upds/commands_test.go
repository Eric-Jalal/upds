package main

import (
	"flag"
	"strings"
	"testing"
)

func TestParseArgsKeepsCommandAfterDoubleDash(t *testing.T) {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	role := fs.String("aws-role-arn", "", "")
	pos, err := parseArgs(fs, []string{"plan.json", "--aws-role-arn", "arn", "--", "sh", "-c", "echo hi"})
	if err != nil {
		t.Fatal(err)
	}
	if *role != "arn" || strings.Join(pos, "|") != "plan.json|sh|-c|echo hi" {
		t.Fatalf("role %q positional %q", *role, pos)
	}
}

func TestParseArgsInterspersed(t *testing.T) {
	fs := flag.NewFlagSet("permissions", flag.ContinueOnError)
	format := fs.String("format", "markdown", "")
	pos, err := parseArgs(fs, []string{"plan.json", "--format", "json"})
	if err != nil || *format != "json" || len(pos) != 1 {
		t.Fatalf("format %q pos %v err %v", *format, pos, err)
	}
}
