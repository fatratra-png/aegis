package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunWarnsThatAegisIsExperimental(t *testing.T) {
	var out bytes.Buffer
	if err := run(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "experimental") {
		t.Errorf("output %q does not say that Aegis is experimental", out.String())
	}
}
