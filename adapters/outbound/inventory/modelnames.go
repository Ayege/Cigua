package inventory

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/ayege/cigua/core/domain"
)

// namedModel is a model that a file names, or a setting the file takes a
// model's name from: the name is then not known from the file.
type namedModel struct {
	name    string
	line    int // 0 in a notebook
	setting bool
	server  bool // a program that serves models, by its image
}

// maxNamed is the most models one file may name and still be read as using
// them. A file with more is a list of models, such as a provider's catalogue
// or a price table, and says nothing about which of them run.
const maxNamed = 40

// modelNames reads the models that code (tokens) or configuration (lines)
// names, by where a literal stands: the value of something called a model
// (model="...", OPENAI_MODEL: ..., --model ...), the argument of a function
// that loads one, or an address on the Hugging Face Hub. Comments are left
// out. list is true, and nothing is returned, for a list of models.
func modelNames(base, ext string, b []byte) (found []namedModel, list bool) {
	if !isModelfile(base, ext) && !slices.ContainsFunc(hints, func(h string) bool { return bytes.Contains(b, []byte(h)) }) {
		return nil, false
	}
	switch {
	case ext == ".ipynb":
		found = codeModels(notebookCode(b), hashComments)
		for i := range found {
			found[i].line = 0
		}
	case isJSON(ext) || sourceExt[ext] && !shellExt[ext]:
		found = codeModels(b, codeComments(ext))
	default:
		found = lineModels(b, base, ext)
	}
	seen, models := map[string]bool{}, 0
	out := found[:0]
	for _, m := range found {
		if !seen[m.name] {
			seen[m.name] = true
			out = append(out, m)
			if !m.setting && !m.server {
				models++
			}
		}
	}
	if models > maxNamed {
		return nil, true
	}
	return out, false
}

// set holds the words of a text.
func set(text string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(text) {
		out[w] = true
	}
	return out
}

// hints are cheap to look for, and a file without any of them names no model
// that the rules below can find.
var hints = []string{
	"odel", "MODEL", "gpt-", "claude-", "gemini-", "embedding", "huggingface", "hf://", "hf.co", "hf_hub", "repo_id", "from_pretrained", "SentenceTransformer", "CrossEncoder", "InferenceClient", "LLM(",
	"OpenAI", "openai", "Mistral", "Groq", "hf download", "llm", "LLM", "engine", "deployment", "DEPLOYMENT", "SAGEMAKER", "llama", "vllm", "text-generation-inference", "tgi", "triton", "sglang", "localai", "lmdeploy", "kserve", "litellm", "gateway", "agent-router",
}

// ---- what a name looks like ----

var (
	// modelFamily matches the whole name of a model of a known family, with
	// the provider before it: us.anthropic.claude-..., openai/gpt-..., and a
	// tag after it. Such a name is a model's whatever words are in it
	// (placeholder).
	modelFamily = regexp.MustCompile(`(?i)^(?:[\w@~-]+[./:])*(?:[a-z0-9]+-)?(?:` + strings.Join([]string{
		`(?:chat)?gpt-(?:[3-9]|oss|image|live|realtime|audio)`, `o[1-9](?:-(?:mini|preview|pro)|$)`, `text-embedding-`, `whisper-(?:\d|large|medium|small|base|tiny)`, `dall-e-`,
		`claude-(?:\d|opus|sonnet|haiku|instant|fable|mythos|v\d)`, `gemini-(?:\d|pro|flash|embedding|live)`, `gemma-?\d`, `(?:code)?llama-?[234]`,
		`mistral-(?:\d|large|medium|small|nemo|tiny|embed)`, `mixtral-`, `ministral-`, `codestral-`, `devstral-`, `magistral-`, `pixtral-`,
		`qwen-?(?:\d|max|plus|turbo|vl|coder)`, `qwq-`, `deepseek-(?:r\d|v\d|chat|coder|reasoner)`, `phi-?\d`, `command-(?:r|a|light)`,
		`embed-(?:english|multilingual|v\d)`, `rerank-(?:english|multilingual|v\d)`, `grok-\d`, `kimi-k\d`, `glm-\d`, `minimax-m\d`,
		`nova-(?:micro|lite|pro|premier|canvas|reel|sonic|\d)`, `titan-(?:text|embed|image)`, `jamba-`, `nemotron-`, `granite-\d`, `smollm`,
		`bge-(?:small|base|large|m3|reranker)`, `all-minilm-`, `all-mpnet-`, `stable-diffusion-`, `voyage-\d`, `olmo-?\d`, `starcoder`, `sonar-`,
	}, "|") + `)[\w.:@+-]*$`)

	// manyModels matches the name of a table of models, whose keys are any
	// names: RERANKING_MODEL_IDS, models, modelAliases.
	manyModels = regexp.MustCompile(`(?i)models|model_?(?:ids|names|map|mapping|aliases)`)

	// provider matches what is named after a provider of models, such as a
	// client made for one model: openai("gpt-4o"), ChatAnthropic("...").
	provider = regexp.MustCompile(`(?i)openai|anthropic|claude|gemini|google|vertex|bedrock|groq|mistral|xai|deepseek|cohere|together|fireworks|perplexity|openrouter|ollama|azure|litellm|replicate|huggingface|deployment|engine|llm|^lm$|^agent$|judge|chatclient|embeddingclient`)

	// sdkModel matches the constants that SDKs have for models:
	// openai.ChatModelGPT4oMini, Model.CLAUDE_SONNET_4_5, openai.GPT4o.
	sdkModel = regexp.MustCompile(`^(?:(?:Chat|Embedding|Image|Audio|Speech|Beta)?Model_?)?(?:GPT_?\d|GPTOSS|ChatGPT_?\d|CHATGPT_\d|O[134](?:Mini|_MINI|Pro|_PRO|$)|Claude_?(?:\d|Opus|Sonnet|Haiku|Instant|Fable|V\d)|CLAUDE_(?:\d|OPUS|SONNET|HAIKU|INSTANT|FABLE|V\d)|Gemini_?\d|GEMINI_\d|TextEmbedding_?(?:3|Ada)|TEXT_EMBEDDING_(?:3|ADA)|DallE_?\d|DALL_E_\d|Whisper_?1|WHISPER_1)\w*$`)

	identifier  = regexp.MustCompile(`^[A-Za-z0-9@~][\w.:/@+~-]{1,199}$`)
	environment = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)
	fileName    = regexp.MustCompile(`(?i)\.(?:gguf|bin|pt|pth|onnx|safetensors|ckpt|pkl|json|jsonl|ya?ml|toml|py|ts|js|tsx|rs|go|md|txt|html|css|svg|png|zip|tar|gz|log|csv|sh|com|io|org|net|dev|ai/.*)$`)
	mediaType   = regexp.MustCompile(`^(?:application|text|image|audio|video|multipart)/`)
	placeholder = regexp.MustCompile(`(?i)(?:^|[-_/:.])(?:my|your|test|fake|mock|dummy|example|foo|bar|invalid|unknown|nonexistent|placeholder|sample|stub|x+)(?:$|[-_/:.\d])|^models?\b|-models?$|^(?:provider|org|name|owner|dep|oauth)[/:]|^n/a$|^arn:aws[\w-]*:(?:[ac-rt-z]|s[^a]|b[^e])`)
	providers   = regexp.MustCompile(`(?i)^(?:(?:amazon|aws)-bedrock|azure-(?:openai|ai|foundry)|(?:google-)?vertex-ai|google-vertex|github-(?:copilot|models)|hugging-?face|open-?router|open-?ai|together-ai|fireworks-ai|workers-ai|utf-?8)$`)
	// secretLike matches API keys by their prefix, and any long run of letters
	// and digits: the list goes into a BOM that others read.
	secretLike  = regexp.MustCompile(`^(?:[sp]k[-_]|rk_|gh[opsur]_|github_pat_|glpat-|hf_|gsk_|xox[a-z]-|A[KS]IA[0-9A-Z]{12}|AIza|nvapi-|r8_|pplx-|ya29\.|eyJ|xai-|fw_|csk-|tvly-|dapi|lsv2_)|[A-Za-z0-9]{32}|^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	versionOnly = regexp.MustCompile(`^v?[\d._-]+$`)
	hubAddress  = regexp.MustCompile(`(?:hf://|https?://(?:huggingface\.co|hf\.co)/)([\w.-]+/[\w.-]+)(/resolve/|/blob/|/tree/|@|$)`)
)

// aliases are the names of a model without a number or a dash.
var aliases = set("sonnet opus haiku")

// hubSections are first parts of a Hub address that are no organisation.
var hubSections = set("datasets spaces docs papers blog api models settings join collections oauth login organizations")

// named is the model v names where a model's name is expected, or "".
func named(v string) string {
	if len(v) > 200 || secretLike.MatchString(v) {
		return ""
	}
	if m := hubModel(v); m != "" {
		return m
	}
	if aliases[v] {
		return v
	}
	if !strings.ContainsAny(v, "-/:0123456789") || strings.Contains(v, "//") || strings.HasSuffix(v, "/") || strings.HasSuffix(v, "-") || strings.HasSuffix(v, ":") ||
		!identifier.MatchString(v) || environment.MatchString(v) || fileName.MatchString(v) || mediaType.MatchString(v) || versionOnly.MatchString(v) ||
		providers.MatchString(v) || placeholder.MatchString(v) && !modelFamily.MatchString(v) {
		return ""
	}
	return v
}

// hubModel is the model of a Hugging Face address, "org/name", or "".
func hubModel(v string) string {
	if !strings.Contains(v, "://") {
		return ""
	}
	m := hubAddress.FindStringSubmatch(v)
	if m == nil || hubSections[m[1][:strings.Index(m[1], "/")]] {
		return ""
	}
	return m[1]
}

// notModel are words that make a name with "model" in it the name of
// something else: model_path, ModelProvider, dataModel.
var notModel = set(`
	path dir directory folder file files type types class provider providers family version url uri kind label description title prefix suffix format
	field view db data schema table card context protocol hash size status state error message module package meta metadata response group owner icon
	color v effort mode domain service server endpoint registry user username address asset device vehicle threat business permission validation bucket role region host port timeout tokens temperature`)

// credential are the words of a name whose value is a secret. What such a name
// governs is never a model's name, whatever else governs it.
var credential = set(`
	key keys apikey token secret secrets password passwd passphrase pass pwd cred creds credential credentials auth authorization bearer jwt signature sig salt`)

// isCredential reports a name that says its value is a secret: apiKey,
// MODEL_PASS, SecretStr.
func isCredential(name string) bool {
	return slices.ContainsFunc(words(name), func(w string) bool { return credential[w] })
}

// isModelKey reports a name that says its value is a model: model, modelId,
// OPENAI_MODEL, embedding-models, getGatewayModel.
func isModelKey(name string) bool {
	model, all := false, words(name)
	for i, w := range all {
		if w == "path" && i > 0 && all[i-1] == "or" { // model_name_or_path
			continue
		}
		if credential[w] || notModel[w] {
			return false
		}
		model = model || w == "model" || w == "models"
	}
	return model
}

// notSetting are the words, beside notModel, that make a setting with MODEL
// in its name one about a model: its cache, its options.
var notSetting = set("import mapping settings limit enabled cache component computation")

// isSetting reports an environment variable that names a model, or the
// deployment or endpoint that stands for one.
func isSetting(name string) bool {
	if !environment.MatchString(name) {
		return false
	}
	if strings.HasSuffix(name, "OPENAI_DEPLOYMENT_NAME") || strings.HasSuffix(name, "OPENAI_DEPLOYMENT") || name == "SAGEMAKER_ENDPOINT_NAME" {
		return true
	}
	return strings.Contains(name, "MODEL") && isModelKey(name) && !slices.ContainsFunc(words(name), func(w string) bool { return notSetting[w] })
}

// words splits a name at its separators and where its case rises, in lower
// case.
func words(name string) []string {
	var out []string
	start, prev := 0, byte(0)
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '_' || c == '-' || c == '.' || c == '$':
			if i > start {
				out = append(out, strings.ToLower(name[start:i]))
			}
			start = i + 1
		case c >= 'A' && c <= 'Z' && prev >= 'a' && prev <= 'z',
			c >= 'a' && c <= 'z' && prev >= 'A' && prev <= 'Z' && i-1 > start: // the last capital of HTTPModel starts a word
			at := i
			if c >= 'a' {
				at = i - 1
			}
			out = append(out, strings.ToLower(name[start:at]))
			start = at
		}
		prev = c
	}
	if start < len(name) {
		out = append(out, strings.ToLower(name[start:]))
	}
	return out
}

// loaders are functions and arguments that take a model of the Hugging Face
// Hub.
var loaders = set(`
	from_pretrained SentenceTransformer CrossEncoder hf_hub_download snapshot_download repo_id load_model LLM InferenceClient fromPretrained
	from_pretrained_model`)

// ---- code ----

type token struct {
	text string
	line int
	kind byte // 'n' a name, 's' a string, 'o' anything else
}

type comments struct{ line, open, close string }

var hashComments = comments{line: "#"}

var shellExt = set(".sh .bash .zsh .fish .ps1 .bat .cmd")

func codeComments(ext string) comments {
	switch ext {
	case ".py", ".pyi", ".pyx", ".rb", ".r", ".jl", ".ex", ".exs", ".pl":
		return hashComments
	case ".lua":
		return comments{line: "--"}
	case ".clj":
		return comments{line: ";"}
	}
	return comments{"//", "/*", "*/"}
}

// notebookCode joins the code cells of a Jupyter notebook.
func notebookCode(b []byte) []byte {
	var nb struct {
		Cells []struct {
			Type   string          `json:"cell_type"`
			Source json.RawMessage `json:"source"`
		} `json:"cells"`
	}
	if json.Unmarshal(b, &nb) != nil {
		return nil
	}
	var out []byte
	for _, c := range nb.Cells {
		var lines []string
		var text string
		if c.Type != "code" {
			continue
		}
		if json.Unmarshal(c.Source, &lines) == nil {
			text = strings.Join(lines, "")
		} else if json.Unmarshal(c.Source, &text) != nil {
			continue
		}
		out = append(append(out, text...), '\n')
	}
	return out
}

func isName(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// operators longer than one character that the rules below tell apart.
var operators = []string{"===", "!==", "==", "!=", "=>", "->", "::", ":=", "||", "??", "<=", ">=", "&&"}

// tokenize splits code into names, strings and operators, without its
// comments. It knows no language: what it cannot tell, such as a quote in a
// regular expression, ends with the line.
func tokenize(b []byte, c comments) []token {
	var out []token
	line := 1
	// unclosed is how far a quote that nobody closed was read. The same quotes
	// before it stand behind a backslash, and nobody closes them either.
	unclosed := map[byte]int{}
	at := func(i int, s string) bool { return s != "" && bytes.HasPrefix(b[i:], []byte(s)) }
	for i := 0; i < len(b); {
		switch ch := b[i]; {
		case ch == '\n':
			line++
			i++
		case ch <= ' ':
			i++
		case at(i, c.line):
			for i < len(b) && b[i] != '\n' {
				i++
			}
		case at(i, c.open):
			n := bytes.Index(b[i:], []byte(c.close))
			if n < 0 {
				return out
			}
			line += bytes.Count(b[i:i+n], []byte("\n"))
			i += n + len(c.close)
		case at(i, `"""`) || at(i, "'''"):
			n := bytes.Index(b[i+3:], b[i:i+3])
			if n < 0 {
				return out
			}
			// A text of several lines: documentation, or a prompt.
			out = append(out, token{kind: 's', line: line})
			line += bytes.Count(b[i:i+3+n], []byte("\n"))
			i += n + 6
		case ch == '"' || ch == '\'' || ch == '`':
			if i < unclosed[ch] {
				i++
				continue
			}
			s, end, closed := quotedText(b, i)
			if !closed { // a lifetime, an apostrophe, a quote nobody closed
				unclosed[ch] = end
				i++
				continue
			}
			out = append(out, token{s, line, 's'})
			line += bytes.Count(b[i:end], []byte("\n"))
			i = end
		case isName(ch):
			start := i
			for i < len(b) && isName(b[i]) {
				i++
			}
			out = append(out, token{string(b[start:i]), line, 'n'})
		default:
			op := string(ch)
			for _, o := range operators {
				if at(i, o) {
					op = o
					break
				}
			}
			out = append(out, token{op, line, 'o'})
			i += len(op)
		}
	}
	return out
}

// quotedText reads the string that starts at b[i] and where it ends. closed is
// false when it does not end on its line (a backquoted one: in the file).
func quotedText(b []byte, i int) (text string, end int, closed bool) {
	q, j := b[i], i+1
	for ; j < len(b); j++ {
		switch {
		case b[j] == '\\':
			j++
		case b[j] == q:
			return string(b[i+1 : j]), j + 1, true
		case b[j] == '\n' && q != '`':
			return "", j, false
		}
	}
	return "", j, false
}

// withoutTests leaves out the tests that Rust keeps at the end of a source
// file: #[cfg(test)] mod tests { ... }.
func withoutTests(toks []token) []token {
	for i := 0; i+8 < len(toks); i++ {
		if toks[i].text == "#" && toks[i+2].text == "cfg" && toks[i+4].text == "test" && toks[i+7].text == "mod" {
			return toks[:i]
		}
	}
	return toks
}

// compared are the functions whose argument a name is compared with or
// looked up by, not used.
var compared = set(`
	startswith startswithany starts_with hasprefix endswith ends_with hassuffix includes contains indexof match matches test replace split equal equals eq
	tobe toequal tocontain expect has includesany tomatchobject tostrictequal notequal strip_prefix trimprefix removeprefix fail errorf println print log`)

func codeModels(b []byte, c comments) []namedModel {
	src := newCode(withoutTests(tokenize(b, c)))
	toks := src.toks
	var out []namedModel
	for i, t := range toks {
		if t.kind == 'n' {
			if i > 0 && (toks[i-1].text == "." || toks[i-1].text == "::") && sdkModel.MatchString(t.text) {
				out = append(out, namedModel{name: t.text, line: t.line})
			}
			if isSetting(t.text) && i > 1 && toks[i-1].text == "." && strings.HasPrefix(toks[i-2].text, "env") {
				out = append(out, namedModel{name: t.text, line: t.line, setting: true})
			}
			continue
		}
		if t.kind != 's' || t.text == "" || len(t.text) > 400 {
			continue
		}
		if isSetting(t.text) {
			if src.readsSetting(i) {
				out = append(out, namedModel{name: t.text, line: t.line, setting: true})
			}
			continue
		}
		if strings.ContainsRune(t.text, ' ') || isKey(toks, i) {
			continue
		}
		names, compare := src.governors(i)
		if compare || slices.ContainsFunc(names, isCredential) {
			continue
		}
		hub := strings.Contains(t.text, "://")
		family := sync.OnceValue(func() bool { return len(t.text) <= 200 && modelFamily.MatchString(t.text) })
		if hub || slices.ContainsFunc(names, func(n string) bool {
			return isModelKey(n) || loaders[n] && strings.ContainsAny(t.text, "/-") || family() && provider.MatchString(n)
		}) {
			if strings.HasPrefix(t.text, "${") { // a default in a setting of JSON
				for _, m := range valueModels(t.text) {
					m.line = t.line
					out = append(out, m)
				}
			} else if v := named(t.text); v != "" && (!hub || v != t.text) {
				out = append(out, namedModel{name: v, line: t.line})
			}
		}
	}
	return out
}

// readers are the names around a string that names a setting: getenv("X"),
// environ["X"], Field(alias="X"), get_param("X").
var readers = regexp.MustCompile(`(?i)env|^var$|^get|param|fetch|lookup|secret|config|setting|propert|alias`)

// keeper is the name of what holds a setting's name: MODEL_ENV = "X".
var keeper = regexp.MustCompile(`(?i)env|alias|config|setting`)

// readsSetting reports whether the setting named at i is read, or given a
// value, there. The same words in capitals also name an action, an error or an
// enum's value: dispatch({type: "SET_MODEL"}).
func (c code) readsSetting(i int) bool {
	toks := c.toks
	if i+2 < len(toks) && toks[i+1].text == ":" && toks[i+1].kind == 'o' { // {"X": "..."}, but not {"X": 1}
		v := toks[i+2]
		return i > 0 && (toks[i-1].text == "{" || toks[i-1].text == ",") && (v.kind != 'n' || v.text[0] < '0' || v.text[0] > '9')
	}
	if i > 0 && toks[i-1].kind == 'o' {
		p := i - 1
		if toks[p].text == "," {
			p = c.around(p)
		}
		if p > 0 && (toks[p].text == "(" || toks[p].text == "[") {
			for q := p - 1; q >= 0 && q > p-9 && (toks[q].kind == 'n' || strings.Contains(". :: < >", toks[q].text)); q-- {
				if toks[q].kind == 'n' && readers.MatchString(toks[q].text) {
					return true
				}
			}
		}
	}
	names, _ := c.governors(i)
	return slices.ContainsFunc(names, func(n string) bool { return n != toks[i].text && keeper.MatchString(n) })
}

// isKey reports a string that something is looked up by: the key of a map, a
// case of a switch or match, or one side of a comparison.
func isKey(toks []token, i int) bool {
	next, prev := "", ""
	if i+1 < len(toks) && toks[i+1].kind == 'o' {
		next = toks[i+1].text
	}
	if i > 0 {
		prev = toks[i-1].text
	}
	switch next {
	case "==", "!=", "===", "!==", "=>":
		return true
	case ":":
		return prev != "?"
	case "|": // "a" | "b" => in Rust, and a type in TypeScript
		return true
	}
	switch prev {
	case "==", "!=", "===", "!==", "case", "|", "in":
		return true
	}
	return false
}

// weakKeys name an item, and what it is an item of says the rest:
// models: [{name: "..."}], add_argument("--model", default="...").
var weakKeys = set("name id value default slug defaultValue default_value fallback")

// wrappers are functions that hand their argument on, so that what the call
// is the value of says what it is.
var wrappers = set(`
	some ok from into of string str new to_string default defaultvalue unwrap_or unwrap_or_else or orelse get getenv env var field option argument
	coalesce create ptr pointer optional cow arc secretstr`)

// maxBack is how many steps governors takes back from a string.
const maxBack = 60

// governors lists the names that say what the string at i is: the variable
// or key it is the value of, the function it is an argument of, and for a
// default (env.X || "...", getenv("X", "..."), var("X").unwrap_or("..."))
// what it stands in for. compare is true for an argument of a function that
// compares.
func (c code) governors(i int) (names []string, compare bool) {
	toks := c.toks
	p, later := i-1, false
	for range maxBack {
		if p < 0 {
			return names, false
		}
		t := toks[p]
		switch {
		case t.text == "," && t.kind == 'o':
			if p > 0 && toks[p-1].kind == 's' && strings.HasPrefix(toks[p-1].text, "--") { // ["--model", "..."]
				return append(names, toks[p-1].text), false
			}
			open := c.around(p)
			later = later || c.stringBefore(open, p)
			p = open
			names = append(names, c.settings(p, i)...)
		case t.text == "(" && t.kind == 'o':
			p--
			if p >= 0 && toks[p].text == "!" { // a macro of Rust
				p--
			}
			if p < 0 || toks[p].kind != 'n' {
				continue // only brackets
			}
			callee := toks[p].text
			if l := strings.ToLower(callee); compared[l] || strings.HasPrefix(l, "assert") {
				return names, true
			}
			pass := wrappers[strings.ToLower(callee)]
			if later && !pass && !modelFamily.MatchString(toks[i].text) && !isCredential(callee) {
				return names, false // Model("gpt-4o", "..."): the model is the first
			}
			names = append(names, callee)
			for p >= 2 && p > i-maxBack && (toks[p-1].text == "." || toks[p-1].text == "::") {
				if toks[p-2].kind == 'n' {
					if p -= 2; pass {
						names = append(names, toks[p].text)
					} else if m := provider.FindString(toks[p].text); m != "" { // not the class of a builder: OpenAiChatModel.builder().user("...")
						names = append(names, m)
					}
					continue
				}
				if toks[p-2].text != ")" { // var("X").unwrap_or("...")
					return names, false
				}
				open := c.in[p-2]
				names = append(names, c.settings(open, p-2)...)
				if p = open - 1; p < 0 || toks[p].kind != 'n' {
					return names, false
				}
			}
			if p--; !pass {
				return names, false
			}
		case t.text == "[" && t.kind == 'o':
			if p--; p >= 0 && (toks[p].kind == 'n' || toks[p].text == "]") && toks[p].text != "return" { // x["..."]
				return names, false
			}
		case t.text == "{" && t.kind == 'o':
			p--
		case (t.text == "=" || t.text == ":=") && t.kind == 'o':
			to := assigned(toks, p)
			if names = append(names, to...); len(to) == 0 || !weakKeys[to[0]] {
				return names, false
			}
			p = c.around(p)
			names = append(names, c.settings(p, i)...)
		case t.kind == 'o' && (t.text == ":" || t.text == "=>" && p > 0 && (toks[p-1].kind == 's' || p > 1 && toks[p-2].text == ":")):
			if p == 0 || toks[p-1].kind == 'o' {
				p--
				continue
			}
			if p > 1 && toks[p-2].text == "?" { // c ? "..." : "..."
				p -= 2
				continue
			}
			key := toks[p-1].text
			names = append(names, key)
			if p = c.around(p - 1); p < 0 || toks[p].text != "{" {
				return names, false
			}
			if !weakKeys[key] { // MODEL_IDS = {"fast": "..."}
				if p > 1 && (toks[p-1].text == "=" || toks[p-1].text == ":") {
					for _, to := range assigned(toks, p-1) {
						if manyModels.MatchString(to) {
							names = append(names, to)
						}
					}
				}
				return names, false
			}
		case t.text == "||" || t.text == "??" || t.text == "or" || t.text == "?" || t.text == "else":
			stands := t.text != "?" && t.text != "else" // for what is before it, which is no condition
			for p--; p >= 0 && p > i-maxBack && toks[p].line == t.line && (toks[p].kind == 'n' && toks[p].text != "return" || toks[p].kind == 's' && !stands || toks[p].text == "." || toks[p].text == ")" || toks[p].text == "]"); p-- {
				switch {
				case toks[p].kind == 'n' && stands:
					names = append(names, toks[p].text)
				case toks[p].text == ")" || toks[p].text == "]":
					open := c.in[p]
					if stands {
						names = append(names, c.settings(open, p)...)
					}
					p = open
				}
			}
		case t.text == "&" || t.text == "*" || t.text == "await" || t.text == "new" || t.text == "f" || t.text == "r" || t.text == "b" || t.text == "move":
			p--
		case t.text == "return" || t.text == "->":
			return names, false
		default:
			return names, false
		}
	}
	return names, false
}

// stringBefore reports a string that is an argument of its own between the
// bracket at open and toks[end].
func (c code) stringBefore(open, end int) bool {
	for p := end - 1; p > open && p > end-maxBack && open >= 0; p-- {
		if c.toks[p].kind == 's' && c.in[p] == open && (c.toks[p-1].text == "(" || c.toks[p-1].text == ",") {
			return true
		}
	}
	return false
}

// settings lists the strings between two brackets that name a setting or a
// flag: what a default beside them stands in for.
func (c code) settings(open, end int) (out []string) {
	if open < 0 {
		return nil
	}
	for p := open; p < min(end, open+maxBack); p++ {
		if c.setting[p] {
			out = append(out, c.toks[p].text)
		}
	}
	return out
}

// assigned is the name that toks[eq], an "=", gives a value, past its type:
// model = , const X: &str = , String model = .
func assigned(toks []token, eq int) []string {
	for p := eq - 1; p >= 0 && p > eq-12; p-- {
		if toks[p].text == ":" && toks[p].kind == 'o' && p > 0 {
			if toks[p-1].text == "?" && p > 1 { // model?: string =
				p--
			}
			if toks[p-1].kind == 'n' {
				if p > 2 && toks[p-2].text == "-" && toks[p-3].text == "v" { // v-model:value=
					return nil
				}
				return []string{toks[p-1].text}
			}
		}
		if t := toks[p]; t.kind == 'o' && strings.ContainsAny(t.text, ";{}(),") || t.line != toks[eq].line {
			break
		}
	}
	if eq > 0 {
		if eq > 2 && toks[eq-2].text == "-" && (toks[eq-3].text == "v" || toks[eq-3].text == "ng") { // v-model="form.a1" binds a field of a form
			return nil
		}
		if toks[eq-1].kind != 'o' {
			return []string{toks[eq-1].text}
		}
		if toks[eq-1].text == "]" && eq > 1 && toks[eq-2].kind == 's' { // os.environ["X"] = , config["model"] =
			return []string{toks[eq-2].text}
		}
	}
	return nil
}

// code is a file's tokens and where each stands: in is the bracket around a
// token, and for a closing bracket the one it closes; -1 is none. setting
// marks the strings that name a setting or a flag.
type code struct {
	toks    []token
	in      []int
	setting []bool
}

func newCode(toks []token) code {
	c := code{toks, make([]int, len(toks)), make([]bool, len(toks))}
	open := []int{-1}
	for i, t := range toks {
		c.in[i] = open[len(open)-1]
		c.setting[i] = t.kind == 's' && (strings.HasPrefix(t.text, "--") || environment.MatchString(t.text))
		if t.kind == 'o' {
			switch t.text {
			case "(", "[", "{":
				open = append(open, i)
			case ")", "]", "}":
				if len(open) > 1 {
					open = open[:len(open)-1]
				}
			}
		}
	}
	return c
}

// around is the bracket around toks[p], or -1.
func (c code) around(p int) int {
	if p < 0 {
		return -1
	}
	if t := c.toks[p]; t.kind == 'o' && (t.text == ")" || t.text == "]" || t.text == "}") && c.in[p] >= 0 {
		return c.in[c.in[p]]
	}
	return c.in[p]
}

// ---- configuration and scripts, line by line ----

var (
	lineKey   = regexp.MustCompile(`([A-Za-z_][\w.-]*)["']?\s*(?::=|\?=|\+=|[:=])\s*`)
	lineFlag  = regexp.MustCompile(`(?:^|[\s"'\[,])--([a-z][\w-]*)["']?(?:[\s=,]+|$)`)
	lineValue = regexp.MustCompile("^(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"',;)}\\]|`]+))")
	expansion = regexp.MustCompile(`^\$\{?(?:(?:localEnv|containerEnv|env):)?(\w+)(?::?[-=]([^}]*)|:([^}]+))?\}?$`)
	workflow  = regexp.MustCompile(`^\$\{\{(.*?)\}\}`)
	variable  = regexp.MustCompile(`\b(?:vars|env|inputs|secrets)\.([\w-]+)`)
	literal   = regexp.MustCompile(`'([^']+)'`)
	fetches   = regexp.MustCompile(`\b(?:ollama\s+(?:pull|run)|vllm\s+serve|ramalama\s+(?:serve|run|pull)|(?:huggingface-cli|hf)\s+download|docker\s+model\s+(?:pull|run))\s+((?:--?[\w-]+(?:=\S+)?\s+)*)["']?([^\s"'\\;&|)]+)`)
	imageLine = regexp.MustCompile(`(?i)^\s*(?:-\s+)?(?:FROM\s+(?:--\S+\s+)*|image\s*:\s*)["']?([^\s"'#]+)`)
	execForm  = strings.NewReplacer(`", "`, " ", `","`, " ", `', '`, " ")
	imageRef  = regexp.MustCompile(`^[\w.:/@+~${}-]{1,255}$`)
	envLine   = regexp.MustCompile(`(?i)^\s*ENV\s+([A-Z_][A-Z0-9_]*)\s+([^\s=]+)$`)
	envName   = regexp.MustCompile(`^\s*-?\s*name:\s*["']?([A-Z][A-Z0-9_]*)["']?\s*$`)
	envValue  = regexp.MustCompile(`^\s*value:\s*`)
	nested    = regexp.MustCompile(`^\s+(?:name|id)\s*:\s*`)
	listItem  = regexp.MustCompile(`^\s*-\s+(?:(?:name|id)\s*:\s*)?`)
)

// maxLine is how much of a line is read: a longer one is data.
const maxLine = 10_000

// lineModels reads the files that are read a line at a time: YAML, TOML,
// .env files, container files, shell scripts and the like.
func lineModels(b []byte, base, ext string) []namedModel {
	var out []namedModel
	pending := "" // the key or flag whose value the next line holds
	modelfile := isModelfile(base, ext)
	for n, raw := range strings.Split(string(b), "\n") {
		if len(raw) > maxLine {
			raw = raw[:maxLine]
		}
		s := strings.TrimRight(uncommented(raw, ext), " \t\r\\")
		if strings.TrimSpace(s) == "" {
			continue
		}
		s = strings.ReplaceAll(s, `\"`, `"`) // JSON in a string of a shell
		add := func(vs ...namedModel) {
			for _, v := range vs {
				v.line = n + 1
				out = append(out, v)
			}
		}
		if pending != "" {
			item := listItem.FindString(s)
			if item == "" && pending == "model" { // model: with name: below it
				item = nested.FindString(s)
			}
			if envValue.MatchString(s) {
				item = envValue.FindString(s)
			}
			if item == "" {
				pending = ""
			} else {
				add(valueModels(s[len(item):])...)
				if strings.HasPrefix(pending, "--") || envValue.MatchString(s) {
					pending = ""
				}
			}
		}
		if m := envLine.FindStringSubmatch(s); m != nil && isModelKey(m[1]) {
			add(valueModels(m[2])...)
		}
		if m := imageLine.FindStringSubmatch(s); m != nil && imageRef.MatchString(m[1]) {
			switch {
			case modelfile && !strings.HasPrefix(m[1], ".") && !strings.HasPrefix(m[1], "/"):
				add(namedModel{name: m[1]})
			case servingImage(m[1]):
				add(namedModel{name: m[1], server: true})
			}
		}
		if m := envName.FindStringSubmatch(s); m != nil && isModelKey(m[1]) {
			pending = m[1]
			continue
		}
		for _, m := range lineKey.FindAllStringSubmatchIndex(s, -1) {
			key := s[m[2]:m[3]]
			if !isModelKey(key) && provider.MatchString(key) && !isCredential(key) { // llm: openai/gpt-4o, as a line of its own, and not a list to choose from
				if before := strings.TrimSpace(s[:m[2]]); before != "" && before != "-" || strings.HasPrefix(s[m[1]:], "[") {
					continue
				}
				for _, v := range valueModels(s[m[1]:]) {
					if modelFamily.MatchString(v.name) {
						add(v)
					}
				}
				continue
			}
			if !isModelKey(key) || m[2] > 0 && strings.ContainsRune("-$", rune(s[m[2]-1])) {
				continue
			}
			if rest := s[m[1]:]; rest == "" {
				pending = key
			} else {
				add(valueModels(rest)...)
			}
		}
		for _, m := range lineFlag.FindAllStringSubmatchIndex(s, -1) {
			if !isModelKey(s[m[2]:m[3]]) {
				continue
			}
			if rest := strings.TrimLeft(s[m[1]:], " "); rest == "" {
				pending = "--" + s[m[2]:m[3]]
			} else {
				add(valueModels(rest)...)
			}
		}
		for _, m := range fetches.FindAllStringSubmatch(execForm.Replace(s), -1) {
			if v := strings.TrimSpace(m[2]); identifier.MatchString(v) && !environment.MatchString(v) {
				add(namedModel{name: v})
			}
		}
		if v := hubModel(s); v != "" {
			add(namedModel{name: v})
		}
	}
	return out
}

// valueModels reads what follows a key: a literal, a list of them, a shell
// expansion with its default, or an expression of a CI workflow.
func valueModels(s string) []namedModel {
	if rest, ok := strings.CutPrefix(s, "["); ok {
		var out []namedModel
		for part := range strings.SplitSeq(strings.SplitN(rest, "]", 2)[0], ",") {
			out = append(out, valueModels(strings.TrimSpace(part))...)
		}
		return out
	}
	if m := workflow.FindStringSubmatch(strings.Trim(s, `"'`)); m != nil {
		var out []namedModel
		for _, v := range variable.FindAllStringSubmatch(m[1], -1) {
			if !isModelKey(v[1]) {
				continue
			}
			if name := v[0]; environment.MatchString(v[1]) {
				out = append(out, namedModel{name: v[1], setting: true})
			} else {
				out = append(out, namedModel{name: name, setting: true})
			}
		}
		for _, v := range literal.FindAllStringSubmatch(m[1], -1) {
			if name := named(v[1]); name != "" {
				out = append(out, namedModel{name: name})
			}
		}
		return out
	}
	m := lineValue.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	v := m[1] + m[2] + m[3]
	if end := strings.IndexByte(s, '}'); end > 0 && m[3] != "" && strings.HasPrefix(s, "${") { // the value's pattern stops at the brace
		v = s[:end+1]
	}
	if e := expansion.FindStringSubmatch(v); e != nil {
		var out []namedModel
		if isSetting(e[1]) {
			out = append(out, namedModel{name: e[1], setting: true})
		}
		if name := named(e[2] + e[3]); name != "" {
			out = append(out, namedModel{name: name})
		}
		return out
	}
	if name := named(v); name != "" {
		return []namedModel{{name: name}}
	}
	return nil
}

// uncommented is the line without its comment: from a "#" outside quotes that
// starts a word, and in HCL from "//" too.
func uncommented(s, ext string) string {
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' && (i == 0 || !isName(s[i-1])):
			quote = c
		case c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t'),
			c == '/' && (ext == ".tf" || ext == ".hcl") && strings.HasPrefix(s[i:], "//"):
			return s[:i]
		}
	}
	return s
}

// servingImage reports the image of a program that serves models, as the
// Kubernetes source knows them.
func servingImage(image string) bool {
	for _, k := range imageKinds {
		if k.re.MatchString(image) {
			return k.kind == domain.AssetEndpoint
		}
	}
	return false
}
