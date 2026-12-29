package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunHelpAliasesPrintUsage(t *testing.T) {
	for _, alias := range []string{"help", "-h", "--help"} {
		var out bytes.Buffer
		if err := runWithOutput([]string{alias}, &out, nil); err != nil {
			t.Fatalf("run %q: %v", alias, err)
		}
		if out.String() != usageText {
			t.Fatalf("run %q output = %q, want usage text", alias, out.String())
		}
		if !strings.Contains(out.String(), "-h") || !strings.Contains(out.String(), "--help") {
			t.Fatalf("usage text does not document help aliases: %q", out.String())
		}
	}
}

func TestRunUnknownCommandIncludesUsage(t *testing.T) {
	var out bytes.Buffer
	err := runWithOutput([]string{"nope"}, &out, nil)
	if err == nil || !strings.Contains(err.Error(), usageText) {
		t.Fatalf("unknown command error = %v, want usage text", err)
	}
}
