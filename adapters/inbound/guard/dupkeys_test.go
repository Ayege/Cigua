package guard

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// tokenDuplicateKeys is the duplicate-key check as it was before B66, on
// encoding/json's tokenizer: the reference the byte scanner must agree
// with.
func tokenDuplicateKeys(body []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	type frame struct {
		object, wantKey bool
		keys            map[string]bool
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if top != nil && top.object {
					top.wantKey = true
				}
				stack = append(stack, &frame{object: d == '{', wantKey: d == '{', keys: map[string]bool{}})
			default:
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if top == nil || !top.object {
			continue
		}
		if !top.wantKey {
			top.wantKey = true
			continue
		}
		k, _ := tok.(string)
		if strings.IndexByte(k, 0) >= 0 {
			return true
		}
		if p := protocolKey([]byte(k)); p != "" {
			k = p
		}
		if top.keys[k] {
			return true
		}
		top.keys[k], top.wantKey = true, false
	}
}

var dupCases = map[string]bool{
	`{}`:                                  false,
	`{"a":1,"b":2}`:                       false,
	`{"a":1,"a":2}`:                       true,
	`{"a":{"a":1},"b":[{"a":1},{"a":2}]}`: false,
	`{"a":{"b":1,"b":2}}`:                 true,
	`[{"a":1},{"a":1}]`:                   false,
	`{"a":"a","b":"a"}`:                   false,
	"{\"ab\":1,\"a\\u0062\":2}":           true,
	`{"id":1,"ID":2}`:                     true, // a protocol key in another case
	`{"x":1,"X":2}`:                       false,
	"{\"param\\u017f\":1,\"params\":2}":   true, // the JSON escape of U+017F, which folds to s
	"{\"param\u017f\":1,\"params\":2}":    true, // U+017F as written
	`{"name\u0000":1}`:                    true,
	`{"a\\":1,"a\\":2}`:                   true,
	`{"a\"b":1,"a\"b":2}`:                 true,
	"{\"é\":1,\"\\u00e9\":2}":             true,
	"{\"a\xff\":1,\"a\xfe\":2}":           true, // both decode to "a" and U+FFFD
	`{"a":[1,"a",{"c":1}],"a":2}`:         true,
	`{"a":1} {"a":2}`:                     false, // two documents
	`"a"`:                                 false,
}

// TestDuplicateKeys: the byte scanner finds what the tokenizer found, and
// an object with more keys than its list holds still finds a repeat.
func TestDuplicateKeys(t *testing.T) {
	var many strings.Builder
	many.WriteString("{")
	for i := range 3 * dupListMax {
		many.WriteString(`"k` + strings.Repeat("x", i) + `":1,`)
	}
	cases := map[string]bool{}
	for in, want := range dupCases {
		cases[in] = want
	}
	cases[many.String()+`"k":2}`] = true
	cases[many.String()+`"ID":1,"id":2}`] = true
	cases[many.String()+`"other":2}`] = false
	for in, want := range cases {
		if got := hasDuplicateKeys([]byte(in)); got != want {
			t.Errorf("hasDuplicateKeys(%.60q) = %v, want %v", in, got, want)
		}
		if ref := tokenDuplicateKeys([]byte(in)); ref != want {
			t.Errorf("reference(%.60q) = %v, want %v", in, ref, want)
		}
	}
}

// FuzzDuplicateKeys (B66): on valid JSON the byte scanner and the tokenizer
// agree, and on any input the scanner finds every repeat the tokenizer
// finds before its first syntax error.
func FuzzDuplicateKeys(f *testing.F) {
	for in := range dupCases {
		f.Add([]byte(in))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		got, ref := hasDuplicateKeys(b), tokenDuplicateKeys(b)
		if json.Valid(b) && got != ref || ref && !got {
			t.Fatalf("hasDuplicateKeys(%q) = %v, tokenizer %v", b, got, ref)
		}
	})
}

// BenchmarkDecodeStreamEvent decodes one small chat chunk the way every
// stream event is decoded (B66): strict JSON, numbers kept, and no repeated
// key.
func BenchmarkDecodeStreamEvent(b *testing.B) {
	ev := []byte(`{"id":"chatcmpl-1","object":"chat.completion.chunk","created":1733000000,"model":"gpt-4o","choices":[{"index":0,"delta":{"content":"token"},"finish_reason":null}]}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := decodeJSON(ev); err != nil {
			b.Fatal(err)
		}
	}
}
