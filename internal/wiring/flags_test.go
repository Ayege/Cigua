package wiring

import (
	"flag"
	"testing"
)

// B459: a library flag shows its argument name, and keeps its own text.
func TestNameLibraryFlags(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.String("kubeconfig", "", "Paths to a kubeconfig.")
	fs.String("other", "", "not a library flag")
	NameLibraryFlags(fs)
	if name, usage := flag.UnquoteUsage(fs.Lookup("kubeconfig")); name != "FILE" || usage != "FILE: Paths to a kubeconfig." {
		t.Errorf("kubeconfig: %q %q", name, usage)
	}
	if name, _ := flag.UnquoteUsage(fs.Lookup("other")); name != "string" {
		t.Errorf("other flag changed: %q", name)
	}
}
