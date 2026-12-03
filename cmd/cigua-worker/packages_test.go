package main

import "testing"

func TestParsePackages(t *testing.T) {
	got, err := parsePackages(" pypi:litellm, npm:@modelcontextprotocol/server-filesystem ,,")
	if err != nil || len(got) != 2 || got[0].Ecosystem != "PyPI" || got[0].Name != "litellm" ||
		got[1].Ecosystem != "npm" || got[1].Name != "@modelcontextprotocol/server-filesystem" {
		t.Fatalf("got %+v %v", got, err)
	}
	if got, err := parsePackages(""); err != nil || len(got) != 0 {
		t.Fatalf("empty: %+v %v", got, err)
	}
	for _, bad := range []string{"litellm", "cargo:serde", "npm:"} {
		if _, err := parsePackages(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}
