package app

import "testing"

func TestNamesOwnListener(t *testing.T) {
	uc := &DecideToolCall{OwnPorts: []string{"8788"}}
	for name, c := range map[string]struct {
		args map[string]any
		want bool
	}{
		"loopback":            {map[string]any{"url": "http://127.0.0.1:8788/v1/approvals"}, true},
		"name":                {map[string]any{"cmd": "curl -X POST LocalHost:8788/v1/approvals/x/approve"}, true},
		"six":                 {map[string]any{"url": "http://[::1]:8788/"}, true},
		"short form":          {map[string]any{"url": "http://127.1:8788"}, true},
		"a name for loopback": {map[string]any{"url": "http://localtest.example:8788/v1"}, true},
		"end of the value":    {map[string]any{"addr": "0.0.0.0:8788"}, true},
		"nested":              {map[string]any{"req": map[string]any{"hosts": []any{"127.0.0.1:8788"}}}, true},
		"a key":               {map[string]any{"routes": map[string]any{"127.0.0.1:8788": "x"}}, true},
		"full width":          {map[string]any{"url": "http://127.0.0.1\uff1a8788/"}, true},
		"hidden character":    {map[string]any{"url": "http://127.0.0.1:87\u200b88/"}, true},
		"leading zeros":       {map[string]any{"url": "http://127.0.0.1:008788/"}, true},
		"another port":        {map[string]any{"url": "http://127.0.0.1:8787/v1"}, false},
		"a longer port":       {map[string]any{"url": "http://127.0.0.1:87880/v1"}, false},
		"a number alone":      {map[string]any{"amount": 8788, "note": "order 8788"}, false},
	} {
		if got := uc.namesOwnListener(c.args); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if (&DecideToolCall{}).namesOwnListener(map[string]any{"url": "http://127.0.0.1:8788"}) {
		t.Error("with no listener nothing is one")
	}
}
