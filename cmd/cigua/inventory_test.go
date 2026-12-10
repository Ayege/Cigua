package main

import (
	"strings"
	"testing"
)

// B402: each inventory command names its own flags in its help, so the
// CLI reference does not list bom's flags as inventory's.
func TestInventoryCommandsNameTheirFlagSet(t *testing.T) {
	for _, name := range []string{"inventory", "bom", "posture"} {
		_, out := runCLI(t, name, "-h")
		if !strings.Contains(out, "Usage of cigua "+name+":") {
			t.Errorf("cigua %s -h:\n%s", name, out)
		}
	}
}
