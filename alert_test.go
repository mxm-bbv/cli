package main

import (
	"strings"
	"testing"
	"time"
)

func TestParseAlertKind(t *testing.T) {
	a, err := parseAlert([]string{"--urgent", "--kind", "audit", "--key", "audit", "--every", "12h", "found", "issues"}, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind != "audit" || !a.Urgent || a.Key != "audit" || a.Every != 12*time.Hour || a.Text != "found issues" {
		t.Fatalf("got %+v", a)
	}
	if a, _ = parseAlert([]string{"--kind", "bogus", "x"}, strings.NewReader("")); a.Kind != "message" {
		t.Errorf("unknown kind became %q", a.Kind)
	}
	if a, _ = parseAlert([]string{"x"}, strings.NewReader("")); a.Kind != "" {
		t.Errorf("no --kind: %q", a.Kind)
	}
	if _, err := parseAlert([]string{"--kind"}, strings.NewReader("")); err == nil {
		t.Error("--kind without a value accepted")
	}
}
