package pluginrt

import (
	"errors"
	"testing"
	"time"
)

func TestPluginHealth(t *testing.T) {
	now := time.Unix(0, 0)
	h := &health{DegradeAfter: 3, ProbeEvery: 10 * time.Second, now: func() time.Time { return now }}
	boom := errors.New("boom")
	for i := 0; i < 2; i++ {
		h.record("p", boom)
	}
	if !h.allow("p") || len(h.degraded()) != 0 {
		t.Fatal("two failures do not degrade")
	}
	h.record("p", boom)
	if h.allow("p") || h.degraded()[0] != "p" {
		t.Fatal("third failure degrades; calls stop")
	}
	now = now.Add(11 * time.Second)
	if !h.allow("p") {
		t.Fatal("one probe after ProbeEvery")
	}
	if h.allow("p") {
		t.Fatal("only one probe per interval")
	}
	h.record("p", nil)
	if !h.allow("p") || len(h.degraded()) != 0 {
		t.Fatal("a successful probe restores the plugin")
	}
}
