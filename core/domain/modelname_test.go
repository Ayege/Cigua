package domain

import (
	"strings"
	"testing"
)

func TestModelNamed(t *testing.T) {
	for _, c := range []struct {
		name, dir string
		beside    []string
		want      bool
	}{
		{"pytorch_model.bin", "x", nil, true},
		{"pytorch_model-00001-of-00002.bin", "x", nil, true},
		{"ggml-base.en.bin", "x", nil, true},
		{"llama-7b-q4_0.bin", "x", nil, true},
		{"consolidated.00.bin", "x", nil, true},
		{"0.bin", "a/checkpoint-500", nil, true},
		{"0.bin", "a/weights", nil, true},
		{"0.bin", "a", []string{"0.bin", "config.json"}, true},
		{"0.bin", "a", []string{"tokenizer.model"}, true},
		{"face.bin", "a", []string{"face.xml"}, true},
		{"face.bin", "a", []string{"other.xml"}, false},
		{"data_level0.bin", "chroma_db/a9d3e3bc", []string{"header.bin", "length.bin", "link_lists.bin"}, false},
		{"dep-graph.bin", "target/debug/incremental/x", []string{"query-cache.bin", "work-products.bin"}, false},
		{"fileHashes.bin", ".gradle/8.0", []string{"fileHashes.lock"}, false},
		{"firmware.bin", "build", nil, false},
	} {
		if got := ModelNamed(c.name, c.dir, NeighboursOf(c.beside)); got != c.want {
			t.Errorf("%s in %s beside %v: %v, want %v", c.name, c.dir, c.beside, got, c.want)
		}
	}
}

func TestPythonPathFile(t *testing.T) {
	for _, c := range []struct {
		name, head string
		want       bool
	}{
		{"distutils-precedence.pth", "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var)\n", true},
		{"_virtualenv.pth", "import _virtualenv", true},
		{"easy-install.pth", "/home/a/src/x\r\n./pkg.egg\n# note\n", true},
		{"model.pth", "PK\x03\x04", false},
		{"model.pth", "\x80\x02}q\x00.", false},
		{"model.pth", "(dp0\nS'a'\np1\n", false},
		{"model.pth", "", false},
		{"model.pth", "/a" + strings.Repeat("a", HeadBytes), false},
		{"model.bin", "import os\n", false},
	} {
		if got := PythonPathFile(c.name, []byte(c.head)); got != c.want {
			t.Errorf("%s %.20q: %v, want %v", c.name, c.head, got, c.want)
		}
	}
}
