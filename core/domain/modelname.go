package domain

import (
	"bytes"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// A .bin file is a model, a firmware image, an index of a database or what a
// compiler left behind, and a .pth file is a PyTorch model or a list of paths
// of Python. The functions of this file tell them apart.

var (
	modelWord = regexp.MustCompile(`(?i)model|weight|pytorch|tensor|checkpoint|ckpt|adapter|lora|embed|encoder|decoder|ggml|gguf|llama|bert|gpt|mistral|gemma|qwen|diffusion|unet|(?:^|[^a-z])vae|consolidated|optimizer|training_args|whisper|fasttext|word2vec|quanti[sz]|(?:^|[^a-z0-9])q[2-8](?:_|\b)`)
	modelDir  = regexp.MustCompile(`(?i)^(?:models?|weights?|checkpoints?|ckpts?|loras?|adapters?|(?:text_|image_)?(?:en|de)coder(?:_\d+)?|unet|vae|transformer)$|^checkpoint-\d+$`)
	// besideModel are files that lie next to the weights of a model.
	besideModel = regexp.MustCompile(`(?i)^(?:config|tokenizer|tokenizer_config|generation_config|adapter_config|preprocessor_config|params|model_index|special_tokens_map)\.json$|\.(?:safetensors|gguf|onnx|index\.json|modelfile)$|^(?:tokenizer\.model|modelfile)$`)
)

// Neighbours is what the names in a directory say of the files with a shared
// extension in it. It is made once for a directory, whatever it holds.
type Neighbours struct {
	model  bool            // a file that lies next to the weights of a model
	graphs map[string]bool // the names, without extension, of the graphs of OpenVINO (.xml) and ncnn (.param)
}

// NeighboursOf reads the names of a directory.
func NeighboursOf(names []string) Neighbours {
	n := Neighbours{graphs: map[string]bool{}}
	for _, name := range names {
		n.model = n.model || besideModel.MatchString(name)
		if ext := path.Ext(name); ext == ".xml" || ext == ".param" {
			n.graphs[strings.TrimSuffix(name, ext)] = true
		}
	}
	return n
}

// ModelNamed reports whether a file with an extension that other programs use
// too is a model by its name, by the directory dir that it lies in or by the
// files beside it.
func ModelNamed(name, dir string, beside Neighbours) bool {
	return beside.model || beside.graphs[strings.TrimSuffix(name, path.Ext(name))] || modelWord.MatchString(name) || modelDir.MatchString(path.Base(dir))
}

// ModelContent reports whether a file starts as the files that hold models do:
// a pickle with a header, a zip archive, GGUF, GGML or HDF5.
func ModelContent(head []byte) bool {
	for _, magic := range []string{"PK\x03\x04", "GGUF", "lmgg", "tjgg", "\x89HDF\r\n\x1a\n"} {
		if bytes.HasPrefix(head, []byte(magic)) {
			return true
		}
	}
	return len(head) >= 2 && head[0] == 0x80 && head[1] >= 2 && head[1] <= 5
}

// PythonPathFile reports whether a .pth file is the kind that Python reads at
// its start: text whose lines are directories or start with import. PyTorch
// writes no such file. head is the start of the file.
func PythonPathFile(name string, head []byte) bool {
	if !strings.EqualFold(path.Ext(name), ".pth") || len(head) == 0 || len(head) >= HeadBytes || !utf8.Valid(head) || bytes.IndexByte(head, 0) >= 0 {
		return false
	}
	for _, l := range strings.Split(string(head), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || l[0] == '#' || strings.HasPrefix(l, "import ") || strings.HasPrefix(l, "import\t") {
			continue
		}
		if strings.ContainsFunc(l, func(r rune) bool { return r < ' ' }) || !strings.ContainsAny(l, `/\\.`) {
			return false
		}
	}
	return true
}
