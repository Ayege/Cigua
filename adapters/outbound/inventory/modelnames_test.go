package inventory

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// TestModelNames reads one file at a time. Expected names are written by
// hand: "name:line", with "$" before a setting and "@" before a server.
func TestModelNames(t *testing.T) {
	for _, c := range []struct{ what, file, text, want string }{
		// Python.
		{"argument", "a.py", "client.chat.completions.create(\n    model=\"gpt-4o\", temperature=0)", "gpt-4o:2"},
		{"keyword in a dict", "a.py", `body = {"model": "claude-sonnet-4-5", "max_tokens": 10}`, "claude-sonnet-4-5:1"},
		{"constant and alias", "a.py", "DEFAULT_MODEL = 'sonnet'\nEMBEDDING_MODEL: str = \"text-embedding-3-small\"", "sonnet:1 text-embedding-3-small:2"},
		{"default of a setting", "a.py", `m = os.environ.get("APP_MODEL", "gpt-4o-mini")`, "$APP_MODEL:1 gpt-4o-mini:1"},
		{"or", "a.py", `name = os.getenv("CHAT_MODEL") or "o3-mini"`, "$CHAT_MODEL:1 o3-mini:1"},
		{"either", "a.py", `model = "gpt-4o" if fast else "gpt-4.1"`, "gpt-4.1:1 gpt-4o:1"},
		{"argparse", "a.py", `p.add_argument("--model", "-m", default="jev-2", help="the model to use, e.g. gpt-9")`, "jev-2:1"},
		{"typer", "a.py", `def main(model: str = typer.Option("qwen3-8b", "--model")): ...`, "qwen3-8b:1"},
		{"pydantic", "a.py", `model_name: str = Field(default="gpt-5", description="x")`, "gpt-5:1"},
		{"client class", "a.py", `llm = ChatOpenAI("gpt-4o")`, "gpt-4o:1"},
		{"init by provider", "a.py", `init_chat_model("openai:gpt-4o")`, "openai:gpt-4o:1"},
		{"loader", "a.py", `AutoModel.from_pretrained("acme/tiny-7b")`, "acme/tiny-7b:1"},
		{"local loader", "a.py", `AutoModel.from_pretrained("./out")`, ""},
		{"sentence transformer", "a.py", `SentenceTransformer("all-MiniLM-L6-v2")`, "all-MiniLM-L6-v2:1"},
		{"Hub address", "a.py", `URL = "https://huggingface.co/acme/tiny-GGUF/resolve/main/x.gguf"`, "acme/tiny-GGUF:1"},
		{"other Hub pages", "a.py", `a = "https://huggingface.co/datasets/acme/tiny"; b = "https://huggingface.co/acme/tiny/discussions"`, ""},
		{"hf scheme", "a.py", `scan("hf://acme/tiny@abc")`, "acme/tiny:1"},
		{"list", "a.py", `models = ["gpt-4o", "gpt-4o", {"name": "o4-mini"}]`, "gpt-4o:1 o4-mini:1"},
		{"table of ids", "a.py", "MODEL_IDS = {\n 'A': 'cohere.rerank-v3-5:0',\n 'B': 'amazon.rerank-v1:0'}", "amazon.rerank-v1:0:3 cohere.rerank-v3-5:0:2"},
		{"other table", "a.py", `model_config = {"timeout": "30-s", "provider": "azure-1"}`, ""},
		{"comment and docstring", "a.py", "# model=\"gpt-4o\"\n\"\"\"\nmodel=\"gpt-4o\"\n\"\"\"\nx = 1", ""},
		{"compared", "a.py", `if model == "gpt-4o" or model.startswith("gpt-5") or model in ("o1-mini", "o3"): pass`, ""},
		{"keys", "a.py", `PRICES_BY_MODEL = {"gpt-4o": 1, "gpt-5": 2}`, ""},
		{"no model", "a.py", `model_path = "a-b"; data_model = "user-1"; model = "user"; model = "my-model"; model = "x.json"; model = "1.2.3"; mode = "a-1"`, ""},
		{"flag in a command", "a.py", `run(["vllm", "--model", "acme/tiny"])`, "acme/tiny:1"},
		{"prose", "a.py", `model_help = "use gpt-4o or better"`, ""},
		{"cloud resource", "a.py", `model_arn = "arn:aws:iotsitewise:us-east-1:1:x/y-1"; model_id = "arn:aws:bedrock:us-east-1::foundation-model/z"`, "arn:aws:bedrock:us-east-1::foundation-model/z:1"},
		// JavaScript and TypeScript.
		{"object", "a.ts", "const r = await openai.chat({\n  model: 'gpt-4o', // gpt-9\n})", "gpt-4o:2"},
		{"AI SDK", "a.ts", `streamText({ model: anthropic("claude-sonnet-4-5") })`, "claude-sonnet-4-5:1"},
		{"AI SDK, alone", "a.ts", `const m = openai.embedding("text-embedding-3-small")`, "text-embedding-3-small:1"},
		{"environment", "a.ts", `const model = process.env.AI_MODEL || "gpt-4o";`, "$AI_MODEL:1 gpt-4o:1"},
		{"settings about a model", "a.py", `a = os.getenv("MODEL_API_KEY", "k-1"); b = os.getenv("MODEL_IMPORT_BUCKET"); c = os.getenv("MODEL_TIMEOUT"); d = os.getenv("AZURE_OPENAI_DEPLOYMENT")`, "$AZURE_OPENAI_DEPLOYMENT:1"},
		{"a setting cut off", "a.yaml", "model: ${\nx_model: ${M\n", ""},
		{"environment, other name", "a.ts", `const m = process.env.AI_MODEL ?? "jev-2";`, "$AI_MODEL:1 jev-2:1"},
		{"optional parameter", "a.ts", `function f(model?: string = "jev-2") {}`, "jev-2:1"},
		{"ternary", "a.ts", `const model = fast ? "jev-2" : "jev-3"`, "jev-2:1 jev-3:1"},
		{"condition on a model", "a.tsx", `className={errors.model ? "border-red-500" : ""}`, ""},
		{"type", "a.ts", `type Model = "gpt-4o" | "gpt-5"`, ""},
		{"block comment", "a.ts", "/* model: \"gpt-4o\"\n */ const model = `jev-2`", "jev-2:2"},
		{"zod", "a.ts", `model: z.string().default("jev-2")`, "jev-2:1"},
		// Go, Rust, Java and the constants of SDKs.
		{"Go", "a.go", "req := Request{\n\tModel: \"jev-2\",\n}", "jev-2:2"},
		{"Go constant", "a.go", `params.Model = openai.ChatModelGPT4oMini; x(anthropic.ModelClaudeSonnet4_5)`, "ChatModelGPT4oMini:1 ModelClaudeSonnet4_5:1"},
		{"Java constant", "a.java", `builder.model(ChatModel.GPT_4O).model(Model.CLAUDE_SONNET_4_5)`, "CLAUDE_SONNET_4_5:1 GPT_4O:1"},
		{"other constant", "a.go", `x := openai.ChatModel; y := http.ModelView`, ""},
		{"Java", "A.java", `String modelName = "jev-2";`, "jev-2:1"},
		{"Rust", "a.rs", "pub const X_MODEL: &str = \"jev-2\";\nlet c = ModelConfig::new(\"jev-3\");\nfn f<'a>(x: &'a str) {}", "jev-2:1 jev-3:2"},
		{"Rust, default of a setting", "a.rs", `let m = std::env::var("GOOSE_MODEL").unwrap_or_else(|_| "jev-2".to_string());`, "$GOOSE_MODEL:1"},
		{"Rust, unwrap_or", "a.rs", `let m = std::env::var("GOOSE_MODEL").unwrap_or("jev-2".into());`, "$GOOSE_MODEL:1 jev-2:1"},
		{"Rust tests", "a.rs", "let model = \"jev-2\";\n#[cfg(test)]\nmod tests {\n let model = \"jev-3\";\n}", "jev-2:1"},
		// Notebooks and JSON.
		{"notebook", "a.ipynb", `{"cells":[{"cell_type":"markdown","source":["model=\"gpt-9\""]},{"cell_type":"code","source":["model = \"gpt-4o\"\n","x"]},{"cell_type":"code","source":"model='o3'"}]}`, "gpt-4o:0 o3:0"},
		{"not a notebook", "a.ipynb", `{"cells": "models"`, ""},
		{"JSON", "a.json", "{\"models\": [\n{\"name\": \"jev-2\", \"engine\": \"a-1\"}], \"args\": [\"--model\", \"jev-3\"]}", "jev-2:2 jev-3:2"},
		{"JSON setting", "devcontainer.json", `{"remoteEnv": {"X_MODEL": "${localEnv:X_MODEL:jev-2}", "Y": "${localEnv:Y_MODEL:jev-3}"}}`, "$X_MODEL:1 jev-2:1"},
		{"names in capitals that are no setting", "a.ts", `const UPDATE_MODEL = "UPDATE_MODEL"; dispatch({ type: "SET_MODEL" }); throw new ApiError("MODEL_NOT_FOUND"); const n = {"MODEL_CONVERGED": 1}; switch (t) { case "DELETE_MODEL": }`, ""},
		{"settings read in other ways", "a.py", `a = os.environ["A_MODEL"]; b = Field(alias="B_MODEL"); C_ENV = "C_MODEL"; d = get_param("D_MODEL")`, "$A_MODEL:1 $B_MODEL:1 $C_MODEL:1 $D_MODEL:1"},
		{"form fields", "a.vue", `<input v-model="form.a1"/><input v-model:value="b.c2"/><input ng-model="vm.x1"/>`, ""},
		{"PHP", "a.php", `$c->create(['model' => 'jev-2', 'x' => 'jev-3']);`, "jev-2:1"},
		{"Ruby", "a.rb", `chat(:model => "jev-2"); chat("model" => "jev-3")`, "jev-2:1 jev-3:1"},
		{"clients and other names, a known family", "a.cs", `new ChatClient("gpt-4o", k); c.GetChatClient("gpt-5"); f(deploymentName: "gpt-4.1"); llm = "o3-mini"; x = "gpt-9"; llm = "jev-2"`, "gpt-4.1:1 gpt-4o:1 gpt-5:1 o3-mini:1"},
		{"no hint but the client", "a.py", `x = ChatOpenAI("o3-mini")`, "o3-mini:1"},
		{"name or path", "a.py", `model_name_or_path = "acme/tiny-7b"; model_path = "acme/x-1"`, "acme/tiny-7b:1"},
		// Configuration and scripts.
		{"YAML, nested name", "a.yaml", "model:\n  name: jev-2\n  provider: x-1\n", "jev-2:2"},
		{"YAML, other keys", "a.yaml", "llm: openai/gpt-4o\nengine: v-8\nllm_api_key: gpt-4-x\n", "openai/gpt-4o:1"},
		{"provider in a help text", "a.sh", "echo \"  -p  pairs (e.g., 'openai:gpt-4o,anthropic:claude-sonnet-4')\"\n", ""},
		{"models to choose from", "a.yml", "agent: [gpt-5, gpt-4o]\nrun: x '{\\\"models\\\":{\\\"agent\\\":[\\\"gpt-5\\\",\\\"o3\\\"]}}'\n", ""},
		{"Modelfile without a hint", "Modelfile", "FROM qwen2.5\n", "qwen2.5:1"},
		{"exec form", "Dockerfile", "RUN hf download acme/tiny\nCMD [\"vllm\", \"serve\", \"acme/b\"]\nENV X_MODEL jev-2\n", "acme/b:2 acme/tiny:1 jev-2:3"},
		{"JSON in a shell string", "a.sh", `curl x -d "{\"model\": \"gpt-4o\"}"`, "gpt-4o:1"},
		{"control characters", "a.yaml", "image: vllm/vllm-openai:v1\x1b[31m\n", ""},
		{"YAML", "a.yaml", "model: jev-2 # not jev-9\n# model: jev-8\nmodel_path: a-1\nllm:\n  model_name: \"jev-3\"\n", "jev-2:1 jev-3:5"},
		{"YAML list", "a.yaml", "models:\n  - jev-2\n  - name: jev-3\nother:\n  - jev-4\n", "jev-2:2 jev-3:3"},
		{"YAML flow list", "a.yaml", "models: [jev-2, 'jev-3']\n", "jev-2:1 jev-3:1"},
		{"Kubernetes environment", "a.yaml", "env:\n- name: OPENAI_MODEL\n  value: jev-2\n- name: OTHER\n  value: jev-3\n", "jev-2:3"},
		{"Kubernetes arguments", "a.yaml", "image: vllm/vllm-openai:v0.6.0\nargs:\n- --model\n- acme/tiny\n- --port\n- \"8-0\"\n", "@vllm/vllm-openai:v0.6.0:1 acme/tiny:4"},
		{"workflow", "a.yml", "env:\n  X_MODEL: ${{ vars.X_MODEL || 'jev-2' }}\n  run: x --models \"${{ inputs.models }}\"\n", "$X_MODEL:2 $inputs.models:3 jev-2:2"},
		{"workflow argument", "a.yml", "claude_args: '--model jev-2 --permission-mode auto'\n", "jev-2:1"},
		{"Compose", "compose.yaml", "services:\n  o:\n    image: ollama/ollama:latest\n    environment:\n      - X_MODEL=jev-2\n", "@ollama/ollama:latest:3 jev-2:5"},
		{"other image", "compose.yaml", "services:\n  model:\n    image: postgres:16\n", ""},
		{"Dockerfile", "Dockerfile", "FROM --platform=linux/amd64 vllm/vllm-openai:v1 AS x\nENV X_MODEL=jev-2\nCMD [\"--model\", \"acme/tiny\"]\n", "@vllm/vllm-openai:v1:1 acme/tiny:3 jev-2:2"},
		{"Modelfile", "Modelfile", "FROM llama3.2\nPARAMETER temperature 1\n", "llama3.2:1"},
		{"Modelfile of a file", "Modelfile", "FROM ./model.gguf\n", ""},
		{"shell", "run.sh", "export X_MODEL=\"${X_MODEL:-jev-2}\"\nollama pull --insecure qwen3 && go run . --model=jev-3\nX_MODEL=\"$model\" y\n", "$X_MODEL:1 jev-2:1 jev-3:2 qwen3:2"},
		{"shell comment", "run.sh", "# ollama pull qwen3\nhf download acme/tiny --local-dir models\n", "acme/tiny:2"},
		{"environment file", ".env.example", "X_MODEL=jev-2\nX_MODEL_PATH=a-1\n", "jev-2:1"},
		{"properties", "a.properties", "spring.ai.openai.chat.options.model=jev-2\n", "jev-2:1"},
		{"TOML", "a.toml", "model = \"o4-mini\"\n[models]\n", "o4-mini:1"},
		{"Terraform", "a.tf", "model_id = \"anthropic.claude-v2\" // x\n// model_id = \"jev-9\"\n", "anthropic.claude-v2:1"},
	} {
		base := strings.ToLower(c.file)
		if !readsModels(base, filepath.Ext(base)) {
			t.Errorf("%s: %s is not read", c.what, c.file)
		}
		if s, list := namesIn(c.file, c.text); s != c.want || list {
			t.Errorf("%s: %q, list %v, want %q", c.what, s, list, c.want)
		}
	}
}

// namesIn is what modelNames reads from a file, as "name:line" in order, with
// "$" before a setting and "@" before a server.
func namesIn(file, text string) (names string, list bool) {
	base := strings.ToLower(file)
	found, list := modelNames(base, filepath.Ext(base), []byte(text))
	var got []string
	for _, m := range found {
		mark := ""
		if m.setting {
			mark = "$"
		} else if m.server {
			mark = "@"
		}
		got = append(got, mark+m.name+":"+strconv.Itoa(m.line))
	}
	slices.Sort(got)
	return strings.Join(got, " "), list
}

// TestModelNamesPathDefaults: a Hub address given as the default of a setting
// that says "model" and "path" is a model; a local path, a template or a path
// about something else is not.
func TestModelNamesPathDefaults(t *testing.T) {
	for _, c := range []struct{ what, file, text, want string }{
		{"parameter", "a.py", "def __init__(self, model_path='openbmb/MiniCPM-Llama3-V-2_5'):\n    pass", "openbmb/MiniCPM-Llama3-V-2_5:1"},
		{"constants", "a.py", "MODEL_PATH = 'acme/tiny-7b'\nMODEL_DIR: str = \"acme/small-1\"\nCKPT_PATH = 'acme/ckpt-1'", "acme/ckpt-1:3 acme/small-1:2 acme/tiny-7b:1"},
		{"shell default", "run.sh", "MODEL_PATH=\"${MODEL_PATH:-OpenMOSS-Team/MOSS-TTS-v1.5}\"\n", "OpenMOSS-Team/MOSS-TTS-v1.5:1"},
		{"shell flag", "run.sh", "python run.py --model-path acme/tiny-7b --model_dir=acme/small-1\n", "acme/small-1:1 acme/tiny-7b:1"},
		{"flag with a default", "a.py", `p.add_argument("--model-path", type=str, default="acme/tiny-7b")`, "acme/tiny-7b:1"},
		{"flag with a default, single quotes", "a.py", `parser.add_argument('--model_path', '-m', default='acme/tiny-7b', help='x')`, "acme/tiny-7b:1"},
		{"environment default", "a.py", `p = os.environ.get("MODEL_PATH", "acme/tiny-7b")`, "acme/tiny-7b:1"},
		{"environment default in TypeScript", "a.ts", `const modelPath = process.env.MODEL_PATH || "acme/tiny-7b";`, "acme/tiny-7b:1"},
		{"key in TypeScript", "a.ts", `const c = { modelPath: "acme/tiny-7b" };`, "acme/tiny-7b:1"},
		{"field in Go", "a.go", "c := Config{\n\tModelPath: \"acme/tiny-7b\",\n}", "acme/tiny-7b:2"},
		{"YAML", "a.yaml", "model_path: acme/tiny-7b\nmodel_dir: \"acme/small-1\"\n", "acme/small-1:2 acme/tiny-7b:1"},
		{"Dockerfile and .env", "Dockerfile", "ENV MODEL_PATH acme/tiny-7b\nARG MODEL_DIR=acme/small-1\n", "acme/small-1:2 acme/tiny-7b:1"},
		{"environment file", ".env.example", "MODEL_PATH=acme/tiny-7b\n", "acme/tiny-7b:1"},
		{"hf scheme", "a.py", `model_path = "hf://acme/tiny@abc"`, "acme/tiny:1"},
		{"JSON", "a.json", `{"model_path": "acme/tiny-7b", "model_dir": "./out", "data_path": "acme/ds-1"}`, "acme/tiny-7b:1"},
		{"notebook", "a.ipynb", `{"cells":[{"cell_type":"code","source":["model_path = 'acme/tiny-7b'"]}]}`, "acme/tiny-7b:0"},
		// Not Hub addresses.
		{"local paths", "a.py", `a = dict(model_path="data/train", checkpoint_path="models/base"); model_path = "./x/y"; model_dir = "../a/b"; model_path = "~/m/n"; model_path = "/abs/m-1"; model_dir = "checkpoints/tiny-7b"`, ""},
		{"Windows and URLs", "a.py", `model_path = "C:\\a\\b"; model_path = "C:/a/b"; model_path = "s3://b/k"; model_path = "gs://b/k"; model_path = "https://example.com/a/b"`, ""},
		{"more than two parts", "a.py", `model_path = "acme/tiny/7b"; model_dir = "weights/acme/tiny-7b"`, ""},
		{"a file", "a.py", `model_path = "acme/tiny.gguf"; model_path = "acme/tiny.pt"`, ""},
		{"joined", "a.py", `model_path = os.path.join("models", "base"); model_dir = os.path.join(root, "acme/tiny-7b"); model_path = Path("acme") / "tiny-7b"`, ""},
		{"templates", "a.py", `model_path = f"{base}/tiny-7b"; model_dir = "${HOME}/m-1"; model_path = "{org}/{name}"; model_path = "%s/x-1"; model_path = "acme/{name}"`, ""},
		{"empty", "a.py", `model_path = ""; model_path = None; def f(model_path=None): pass`, ""},
		{"about data", "a.py", `data_path = "acme/dataset-1"; dataset_path = "acme/ds-1"; output_path = "acme/out-1"; log_path = "acme/log-1"; save_path = "acme/save-1"; image_path = "acme/img-1"; config_path = "acme/conf-1"`, ""},
		{"a model's files", "a.py", `model_output_path = "acme/out-1"; model_save_path = "acme/save-1"; model_cache_dir = "acme/cache-1"; model_data_path = "acme/data-1"; model_config_path = "acme/conf-1"; model_log_dir = "acme/log-1"`, ""},
		{"a path that holds a key", "a.py", `model_path_token = "acme/tiny-7b"; model_path_key = "acme/tiny-7b"`, ""},
		{"a path, not of a model", "a.py", `path = "acme/tiny-7b"; file_path = "acme/tiny-7b"; repo_path = "acme/tiny-7b"; module_path = "acme/tiny-7b"`, ""},
		{"an address of an API", "a.rs", `const OPEN_AI_DEFAULT_MODELS_PATH: &str = "v1/models"; let model_path = "v1/chat"; let models_path = "acme/tiny-7b"; let model_path = "api/v1"; model_dir = "v2/x-1"`, ""},
		{"compared", "a.py", `if model_path == "acme/tiny-7b" or model_path.startswith("acme/small-1"): pass`, ""},
		{"placeholder", "a.py", `model_path = "your-org/your-model"; model_path = "path/to/model"; model_path = "org/name"`, ""},
		{"a key", "a.py", `PATHS_BY_MODEL_PATH = {"acme/tiny-7b": 1}`, ""},
		{"YAML, local", "a.yaml", "model_path: models/base\nmodel_dir: ./out/x\nmodel_path: s3://b/k\n", ""},
		{"shell, local", "run.sh", "MODEL_PATH=\"${MODEL_PATH:-checkpoints/tiny-7b}\"\npython run.py --model-path ./m/x --model_dir=$HOME/m-1\n", ""},
		{"weights a model is made of", "a.py", "p.add_argument('--lora_path', default='acme/lora-7b')\nADAPTER_PATH = 'acme/adapter-1'\nvae_path = 'acme/vae-1'\np.add_argument('--tokenizer_name_or_path', default='acme/tok-1')\ntext_encoder_path = 'acme/clip-1'\npeft_model_dir = 'acme/peft-1'",
			"acme/adapter-1:2 acme/clip-1:5 acme/lora-7b:1 acme/peft-1:6 acme/tok-1:4 acme/vae-1:3"},
		{"folders of a project or a machine", "a.py", `model_path = "pretrained_models/bert"; model_dir = "trained_models/m1"; model_path = "model_zoo/resnet"; model_dir = "artifacts/m-1"; model_path = "save/best-1"; lora_path = "lora/r16"; model_dir = "mnt/models-1"; model_path = "local/llama"`, ""},
		{"a folder or a run's file inside one", "a.py", `MODEL_DIR = "app/models"; model_path = "backend/weights"; weights_path = "yolov8n/best"; ckpt_path = "run1/last"; model_dir = "acme/checkpoints"`, ""},
		{"Go flags", "a.go", "flag.StringVar(&cfg.CheckpointDir, \"checkpoint-dir\", \"acme/tiny-7b\", \"\")\nfs.String(\"model-path\", \"acme/small-1\", \"where\")\ncmd.Flags().StringVarP(&o.Model, \"model\", \"m\", \"gpt-4.1\", \"\")\nflag.String(\"data-path\", \"acme/ds-1\", \"\")",
			"acme/small-1:2 acme/tiny-7b:1 gpt-4.1:3"},
	} {
		if s, list := namesIn(c.file, c.text); s != c.want || list {
			t.Errorf("%s: %q, list %v, want %q", c.what, s, list, c.want)
		}
	}
}

// TestModelNamesLeavesOutDatasets: a Hub address given to something that
// downloads or loads a dataset, or a space, is no model.
func TestModelNamesLeavesOutDatasets(t *testing.T) {
	for _, c := range []struct{ what, file, text, want string }{
		{"download", "a.py", `snapshot_download(repo_id='lmms-lab/Video-MME', repo_type="dataset")`, ""},
		{"download, other order", "a.py", "snapshot_download(\n    repo_type='dataset',\n    local_dir=d,\n    repo_id=\"acme/ds-1\",\n)", ""},
		{"file download, positional", "a.py", `hf_hub_download("acme/ds-1", "f.json", repo_type="dataset")`, ""},
		{"space", "a.py", `snapshot_download(repo_id="acme/app-1", repo_type="space")`, ""},
		{"type of a model", "a.py", `snapshot_download(repo_id="acme/tiny-7b", repo_type="model"); hf_hub_download(repo_id="acme/small-1", filename="x")`, "acme/small-1:1 acme/tiny-7b:1"},
		{"only that call", "a.py", "snapshot_download(repo_id=\"acme/tiny-7b\")\nsnapshot_download(repo_id=\"acme/ds-1\", repo_type=\"dataset\")\nsnapshot_download(repo_id=\"acme/small-1\")", "acme/small-1:3 acme/tiny-7b:1"},
		{"the word in another argument", "a.py", `snapshot_download(repo_id="acme/tiny-7b", allow_patterns=["dataset"], revision="dataset")`, "acme/tiny-7b:1"},
		{"the type of another call", "a.py", `snapshot_download(repo_id="acme/tiny-7b", local_dir=get(repo_type="dataset"))`, "acme/tiny-7b:1"},
		{"loader of datasets", "a.py", `load_dataset(repo_id="acme/ds-1"); datasets.load_dataset(path="x", repo_id="acme/ds-2"); MsDataset.load(repo_id="acme/ds-3"); dataset_snapshot_download(repo_id="acme/ds-4")`, ""},
		{"loader under another name", "a.py", "from datasets import load_dataset as fetch\nfetch(repo_id=\"acme/ds-1\")\nget = load_dataset\nget(repo_id=\"acme/ds-2\")", ""},
		{"a function of datasets", "a.py", "def prepare_dataset(self, name='x', repo_id='acme/ds-1'):\n    pass", ""},
		{"a class of datasets", "a.py", `ds = ImageDataset(repo_id="acme/ds-1")`, ""},
		{"the argument is used for a dataset", "a.py", "def prepare(self, repo_id='acme/ds-1'):\n    return snapshot_download(repo_id=repo_id, repo_type='dataset')", ""},
		{"the variable is used for a dataset", "a.py", "def f():\n    repo_id = \"acme/ds-1\"\n    p = snapshot_download(repo_id, repo_type=\"dataset\")\n    return p", ""},
		{"another function", "a.py", "def f():\n    repo_id = \"acme/ds-1\"\n    return snapshot_download(repo_id=repo_id, repo_type=\"dataset\")\ndef g():\n    repo_id = \"acme/tiny-7b\"\n    return snapshot_download(repo_id=repo_id)", "acme/tiny-7b:5"},
		{"the name is given in a block, and used after it", "a.py", "def f(x):\n    if x:\n        repo_id = 'acme/ds-1'\n    return snapshot_download(repo_id=repo_id, repo_type='dataset')", ""},
		{"the use is in a function inside", "a.py", "def f(x):\n    repo_id = 'acme/ds-1'\n    def g():\n        return snapshot_download(repo_id=repo_id, repo_type='dataset')\n    return g()", ""},
		{"the use is in the next function", "a.py", "class A:\n    def f(self, repo_id='acme/tiny-7b'):\n        return AutoModel.from_pretrained(repo_id)\n    def g(self, repo_id):\n        return snapshot_download(repo_id=repo_id, repo_type='dataset')", "acme/tiny-7b:2"},
		{"the block ends before the use", "a.py", "def f(x):\n    if x:\n        repo_id = 'acme/tiny-7b'\n    g()\ndef g():\n    repo_id = 'a'\n    return snapshot_download(repo_id=repo_id, repo_type='dataset')", "acme/tiny-7b:3"},
		{"given to a function of the file", "a.py", "def fetch(repo_id, **kw):\n    return snapshot_download(repo_id=repo_id, repo_type='dataset', **kw)\nclass A:\n    def f(self):\n        return fetch(repo_id='acme/ds-1', allow_patterns=['*.zip'])", ""},
		{"given to a function of the file, for a model", "a.py", "def fetch(repo_id, **kw):\n    return snapshot_download(repo_id=repo_id, **kw)\nfetch(repo_id='acme/tiny-7b')", "acme/tiny-7b:3"},
		{"given to a function that gives it on, and on", "a.py", "def a(repo_id):\n    return b(repo_id=repo_id)\ndef b(repo_id):\n    return snapshot_download(repo_id=repo_id, repo_type='dataset')\na(repo_id='acme/ds-1')", "acme/ds-1:5"},
		{"a function that calls itself", "a.py", "def a(repo_id, n):\n    return a(repo_id=repo_id, n=n - 1)\na(repo_id='acme/tiny-7b', n=1)", "acme/tiny-7b:3"},
		{"names given to each other", "a.py", "repo_id = 'acme/tiny-7b'\nother = repo_id\nrepo_id = other\nsnapshot_download(repo_id=repo_id)", "acme/tiny-7b:1"},
		{"parameters on several lines", "a.py", "class A:\n    def f(\n        self, repo_id=\"acme/ds-1\"\n    ):\n        return snapshot_download(repo_id=repo_id, repo_type='dataset')", ""},
		{"typed parameter", "a.py", "def f(self, repo_id: str = 'acme/ds-1') -> str:\n    return snapshot_download(repo_id=repo_id, repo_type='dataset')", ""},
		{"the type is a variable that holds a dataset", "a.py", "kind = 'dataset'\nsnapshot_download(repo_id=\"acme/ds-1\", repo_type=kind)", ""},
		{"the type is an argument", "a.py", "def f(rt):\n    snapshot_download(repo_id=\"acme/tiny-7b\", repo_type=rt)", "acme/tiny-7b:2"},
		{"object", "a.ts", `await fetchRepo({ repo_id: "acme/ds-1", repo_type: "dataset" })`, ""},
		{"object, camel case", "a.ts", `download({ repo_id: "acme/ds-1", repoType: 'dataset' })`, ""},
		{"Hub client", "a.ts", `await downloadFile({ repo: { type: "dataset", name: "acme/ds-1" }, path: "x" }); listFiles({ repo: "datasets/acme/ds-2" })`, ""},
		{"loader in TypeScript", "a.ts", `loadDataset({ repo_id: "acme/ds-1" }); fromPretrained("acme/tiny-7b")`, "acme/tiny-7b:1"},
		{"command, type after", "a.sh", "hf download acme/ds-1 --repo-type dataset\nhuggingface-cli download acme/ds-2 --repo-type=dataset --local-dir x\nhf download acme/app-1 --repo-type space", ""},
		{"command, type before", "a.sh", "huggingface-cli download --repo-type dataset acme/ds-1 --local-dir x\nhf download --repo-type=datasets acme/ds-2", ""},
		{"command, a model", "a.sh", "hf download acme/tiny-7b --repo-type model\nhuggingface-cli download --repo-type model acme/small-1\nhf download acme/big-1 --local-dir x", "acme/big-1:3 acme/small-1:2 acme/tiny-7b:1"},
		{"command of a dataset and of a model", "Dockerfile", "RUN hf download acme/ds-1 --repo-type dataset && hf download acme/tiny-7b\nCMD [\"hf\", \"download\", \"acme/ds-2\", \"--repo-type\", \"dataset\"]\n", "acme/tiny-7b:1"},
		{"JSON", "a.json", `{"repo_id": "acme/ds-1", "repo_type": "dataset", "other": {"repo_id": "acme/tiny-7b"}}`, "acme/tiny-7b:1"},
		{"notebook", "a.ipynb", `{"cells":[{"cell_type":"code","source":["snapshot_download(repo_id='acme/ds-1', repo_type='dataset')\n","snapshot_download(repo_id='acme/tiny-7b')"]}]}`, "acme/tiny-7b:0"},
		{"model beside a dataset", "a.py", "m = AutoModel.from_pretrained('acme/tiny-7b')\nd = load_dataset('acme/ds-1')\nsnapshot_download(repo_id='acme/small-1')", "acme/small-1:3 acme/tiny-7b:1"},
		{"a model path that is a download of a dataset", "a.py", `model_path = snapshot_download(repo_id="acme/ds-1", repo_type="dataset")`, ""},
		{"a model given to a function of datasets", "a.py", "def prepare_dataset(self, model_path='acme/tiny-7b'):\n    pass\nbuild_dataset(model='acme/small-1', name='x-1')\nload_dataset(model_name_or_path='acme/big-1')", "acme/big-1:4 acme/small-1:3 acme/tiny-7b:1"},
		{"a function that takes a dataset", "a.py", "def load_data(self, dataset='x', repo_id='acme/ds-1'):\n    pass\ndef load_model(self, name, repo_id='acme/tiny-7b'):\n    pass", "acme/tiny-7b:3"},
		// What the body does with a name says more than the function's name or its other parameters.
		{"a function that takes a dataset and loads a model", "a.py", "def train(dataset, repo_id='acme/tiny-7b'):\n    model = AutoModel.from_pretrained(repo_id)\n    return model.fit(dataset)", "acme/tiny-7b:1"},
		{"a function of datasets that loads a tokenizer", "a.py", "def get_dataset(tokenizer, repo_id='acme/small-1'):\n    tok = AutoTokenizer.from_pretrained(repo_id)\n    return load_dataset('acme/ds-1')\ndef make_dataset(repo_id='acme/ds-2'):\n    return load_dataset(repo_id)", "acme/small-1:1"},
		{"a name used for a model and for a dataset", "a.py", "repo_id = 'acme/tiny-7b'\nmodel = AutoModel.from_pretrained(repo_id)\ncache_dataset(repo_id)\ndef f(repo_id='acme/small-1'):\n    pipeline('text-generation', model=repo_id)\n    snapshot_download(repo_id=repo_id, repo_type='dataset')", "acme/small-1:4 acme/tiny-7b:1"},
		{"a type given to one call", "a.py", "def download(repo_id, repo_type=None):\n    return snapshot_download(repo_id=repo_id, repo_type=repo_type)\ndownload(repo_id='acme/tiny-7b')\ndownload(repo_id='acme/ds-1', repo_type='dataset')", "acme/tiny-7b:3"},
		{"a model and a dataset from one function", "a.py", "def fetch_all(model_repo='acme/tiny-7b', data_repo='acme/ds-1'):\n    snapshot_download(repo_id=model_repo)\n    snapshot_download(repo_id=data_repo, repo_type='dataset')", "acme/tiny-7b:1"},
		{"a name given a dataset, then a model", "a.py", "def f():\n    repo_id = 'acme/ds-1'\n    snapshot_download(repo_id=repo_id, repo_type='dataset')\n    repo_id = 'acme/tiny-7b'\n    snapshot_download(repo_id=repo_id)", "acme/tiny-7b:4"},
		{"a model given to a function named for a dataset", "a.py", "model_id = 'acme/tiny-7b'\nds = build_dataset_for(model_id)", "acme/tiny-7b:1"},
	} {
		if s, list := namesIn(c.file, c.text); s != c.want || list {
			t.Errorf("%s: %q, list %v, want %q", c.what, s, list, c.want)
		}
	}
}

// TestModelNamesListsNoSecret: what is listed goes into a BOM that others
// read, so a key beside a model, or in a setting named after one, stays out.
func TestModelNamesListsNoSecret(t *testing.T) {
	const key = "sk-proj-abc123def456"
	for _, v := range []string{key, "hf_abc123", "gsk_abc123", "AIzaSyA1", "f3a9c1d2e4b5a6978877665544332211", "azure-f3a9c1d2e4b5a6978877665544332211"} {
		if n := named(v); n != "" {
			t.Errorf("the key %s is a model's name", n)
		}
	}
	for file, text := range map[string]string{
		".env":       "MODEL_API_KEY=" + key + "\nMODEL_TOKEN=" + key + "\nEMBEDDING_MODEL_KEY=\"" + key + "\"\n",
		"a.sh":       "export MODEL_API_KEY=${MODEL_API_KEY:-" + key + "}\nMODEL_SECRET=" + key + " run --model-api-key " + key + " --model-key=" + key + "\n",
		"a.yaml":     "model_list:\n  - model_name: jev-2\n    litellm_params:\n      model: openai/jev-2\n      api_key: " + key + "\n- name: MODEL_API_KEY\n  value: " + key + "\nargs: [--model-api-key, " + key + "]\nmodels:\n  openai:\n    key: " + key + "\n    apiKey: " + key + "\n",
		"a.json":     `{"models": [{"name": "jev-2", "apiKey": "` + key + `", "api_key": "` + key + `"}], "model": {"id": "jev-3", "key": "` + key + `", "headers": {"Authorization": "` + key + `"}}, "modelApiKey": "` + key + `"}`,
		"a.py":       `k = os.getenv("MODEL_API_KEY", "` + key + `"); llm = ChatOpenAI(model="jev-2", api_key="` + key + `"); model_key = "` + key + `"; c = OpenAI("` + key + `"); Model(api_key="` + key + `", token=x or "` + key + `")`,
		"a.ts":       `createOpenAI({ apiKey: "` + key + `" })("jev-2"); const modelToken = process.env.MODEL_TOKEN ?? "` + key + `"; models.set({ model: "jev-3", headers: { "x-api-key": "` + key + `" } })`,
		"a.go":       `cfg := Model{Name: "jev-2", APIKey: "` + key + `", Token: "` + key + `"}; c := NewModelClient("` + key + `")`,
		"a.tf":       "model_api_key = \"" + key + "\"\n",
		"Dockerfile": "ENV MODEL_API_KEY=" + key + "\nARG MODEL_TOKEN=" + key + "\n",
	} {
		found, _ := modelNames(strings.ToLower(file), filepath.Ext(file), []byte(text))
		for _, m := range found {
			if strings.Contains(m.name, "sk-") {
				t.Errorf("%s lists the key as a model (line %d)", file, m.line)
			}
		}
	}
}

// TestModelNamesListsNoPlainSecret: a key without a known prefix is told from
// a model by the name it is given to, or by its place in a call.
func TestModelNamesListsNoPlainSecret(t *testing.T) {
	const key = "3f2a-plain-1"
	for file, text := range map[string]string{
		".env":       "MODEL_PASS=" + key + "\nMODEL_PASSWD=" + key + "\nMODEL_PWD=" + key + "\nMODEL_CREDS=" + key + "\nMODEL_JWT=" + key + "\nMODEL_BEARER=" + key + "\nMODEL_SECRET=" + key + "\nMODEL_AUTH=" + key + "\nMODEL_USER=" + key + "\n",
		"A.java":     `OpenAiChatModel.builder().apiKey("` + key + `").organizationId("` + key + `").modelName("jev-2").build(); OpenAiChatModel.withApiKey("` + key + `"); new OpenAiChatModel("jev-2", "` + key + `");`,
		"a.py":       `createModel("gpt-4o", "` + key + `"); LLM("acme/tiny", "` + key + `"); Model("gpt-4o", SecretStr("` + key + `")); m = Model("gpt-4o", api_key="` + key + `"); os.environ["MODEL_PASS"] = "` + key + `"`,
		"a.go":       `m := NewModel("gpt-4o", "` + key + `"); flag.String("model-key", "` + key + `", "x")`,
		"a.yaml":     "model_list:\n  - model_name: jev-2\nmodels:\n  - api_key: " + key + "\n    name: jev-3\nmodel: [{name: jev-4, api_key: " + key + "}]\n",
		"Dockerfile": "ENV MODEL=jev-2 MODEL_PASS=" + key + "\nENV MODEL_KEY " + key + "\n",
	} {
		base := strings.ToLower(file)
		found, _ := modelNames(base, filepath.Ext(base), []byte(text))
		for _, m := range found {
			if m.name == key || strings.HasSuffix(m.name, ":") {
				t.Errorf("%s lists %q as a model (line %d)", file, m.name, m.line)
			}
		}
	}
	for _, v := range []string{"xai-abc", "dapi12", "0b2f5c1e-1111-4222-8333-abcdefabcdef"} {
		if n := named(v); n != "" {
			t.Errorf("the key %s is a model's name", n)
		}
	}
}

// TestFilesystemListsModelsNamedInCode: each is an endpoint at FILE#NAME, as
// an AI-BOM of Cisco AI BOM has it. Tests, lists of models and files that
// cannot be read are counted, and package manifests name packages.
func TestFilesystemListsModelsNamedInCode(t *testing.T) {
	root := t.TempDir()
	var list strings.Builder
	for i := range maxNamed + 1 {
		list.WriteString("{\"model\": \"jev-" + strconv.Itoa(i) + "\"}\n")
	}
	for rel, body := range map[string]string{
		"src/app.py":                "import os\nmodel = os.getenv(\"APP_MODEL\", \"gpt-4o\")\n",
		"deploy/vllm.yaml":          "apiVersion: apps/v1\nkind: Deployment\nspec: {}\nimage: vllm/vllm-openai:v1\nargs: [\"--model\", \"acme/tiny\"]\n",
		"src/catalog.json":          list.String(),
		"tests/test_app.py":         `model = "gpt-4o"`,
		"src/app.test.ts":           `const model = "gpt-4o"`,
		"tests/plain.py":            "x = 1",
		".github/workflows/t.yml":   "env:\n  X_MODEL: o3-mini\n",
		"Cargo.toml":                "models = [\"a-1\"]\n",
		"package-lock.json":         `{"model": "a-1"}`,
		"node_modules/x/i.js":       `const model = "gpt-4o"`,
		"README.md":                 "model: gpt-4o\n",
		"src/i18n/messages/de.json": `{"model": "Tool-Aufruf"}`,
		"src/locales/pt-BR/a.ts":    `export default {model: "Modelo-1"}`,
		"src/i18n/languages.yml":    "model: o4-mini\n",
		"big.py":                    `model = "gpt-4o"` + strings.Repeat(" ", maxMCPConfig),
	} {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	as, unread, err := (&Filesystem{Root: root}).DiscoverPartial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range as {
		if a.Kind != domain.AssetEndpoint || a.Location != a.Properties["file"]+"#"+a.Name {
			t.Errorf("not an endpoint at FILE#NAME: %+v", a)
		}
		got = append(got, a.Location+" "+a.Properties["line"]+a.Properties["unresolved"]+a.Properties["serves_models"])
		if (a.Properties["named_model"] == valTrue) == (a.Properties["serves_models"] == valTrue) {
			t.Errorf("a name is a model's or a server's: %+v", a)
		}
	}
	slices.Sort(got)
	want := []string{
		".github/workflows/t.yml#o3-mini 2", "deploy/vllm.yaml#acme/tiny 5", "deploy/vllm.yaml#vllm/vllm-openai:v1 4true",
		"src/app.py#${APP_MODEL} 2true", "src/app.py#gpt-4o 2", "src/i18n/languages.yml#o4-mini 1",
	}
	if !slices.Equal(got, want) {
		t.Errorf("models %q, want %q", got, want)
	}
	if w := []domain.UnreadInput{{Kind: unreadSource, Files: 1}, {Kind: unreadLists, Files: 1}, {Kind: unreadTests, Files: 2}}; !slices.Equal(unread, w) {
		t.Errorf("unread %v, want %v", unread, w)
	}
}

// A file is read in time that grows with its size, not with its square,
// whatever its brackets, lists and quotes: four times the text may take about
// four times as long, never sixteen. The race detector slows every size alike.
func TestModelNamesIsBounded(t *testing.T) {
	took := func(b []byte, ext string) time.Duration {
		best := time.Duration(1 << 62)
		for range 3 {
			start := time.Now()
			modelNames("a"+ext, ext, b)
			best = min(best, time.Since(start))
		}
		return best
	}
	for name, unit := range map[string]string{
		"list": `"a-1", `, "nested": `["a-1", `, "keys": `"model": "a-1", `, "chain": `x("a").`, "settings": `f("A_MODEL", `, "or": `a or "b-1" `, "quotes": `"`, "escaped quotes": `\"model\": `, "escaped apostrophes": `\'a-1\' `, "escaped backquotes": "\\`a", "flags": `--model `, "lines": "model:\n- \n",
		"names given on one line": `repo_id = 'acme/tiny-7b'; `, "paths on one line": `model_path = 'acme/tiny-7b'; `, "defaults on one line": `def f(repo_id='acme/tiny-7b'): g(repo_id=repo_id); `,
	} {
		for _, ext := range []string{".py", ".yaml"} {
			small := took([]byte("model = ["+strings.Repeat(unit, (1<<16)/len(unit))), ext)
			large := took([]byte("model = ["+strings.Repeat(unit, (1<<18)/len(unit))), ext)
			if large > 8*small+50*time.Millisecond {
				t.Errorf("%s%s: %s for 64 KiB, %s for 256 KiB", name, ext, small, large)
			}
		}
	}
}

// FuzzModelNames: the reader takes any file of an untrusted tree.
func FuzzModelNames(f *testing.F) {
	f.Add("a.py", `m = os.environ.get("APP_MODEL", "gpt-4o-mini") or x["model"]`)
	f.Add("a.rs", "const X_MODEL: &str = \"jev-2\"; // }\n#[cfg(test)]\nmod tests {")
	f.Add("a.yaml", "- name: X_MODEL\n  value: ${{ vars.X_MODEL || 'a-1' }}\nargs: [--model, \"${M:-b-2}\"]")
	f.Add("a.py", "def f(repo_id='a-1/b'):\n    g(repo_id=repo_id)\ndef g(repo_id):\n    f(repo_id=repo_id, repo_type=x)\nx = y\ny = x\nsnapshot_download(repo_id=y, repo_type=x)")
	f.Add("a.ipynb", `{"cells":[{"cell_type":"code","source":["model='a-1'"]}]}`)
	f.Fuzz(func(t *testing.T, name, text string) {
		if len(text) > 1<<16 {
			return
		}
		base := strings.ToLower(filepath.Base(name))
		found, list := modelNames(base, filepath.Ext(base), []byte(text))
		if list && found != nil || len(found) > 2*maxNamed+len(text) {
			t.Fatalf("%d names, list %v", len(found), list)
		}
		for _, m := range found {
			if m.name == "" || len(m.name) > 4096 || strings.ContainsAny(m.name, "\n\r") {
				t.Fatalf("name %q", m.name)
			}
		}
	})
}
