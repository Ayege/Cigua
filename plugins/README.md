# plugins

Reference plugins, each built as its own signed, digest-pinned image.

The plugins in this folder are Apache-2.0, like the rest of Cigua
([ADR-0095](../docs/adr/0095-apache-license-with-attribution.md)); the
upstream tools and models they wrap keep their own licenses, named in
`index.yaml`.

| Plugin | Kind | Notes |
|---|---|---|
| `toy-detector/` | Detector (Go) | Regex toy for the conformance kit; not a real detector |
| `toy-detector-py/` | Detector (Python SDK) | Same behavior, shows the SDK |
| `toy-extractor/` | Extractor (Go) | Reference Extractor for the conformance kit: plain text, HTML (with hidden elements), simple PDFs ([ADR-0014](../docs/adr/0014-multimodal-extraction.md)) |
| `doc-extractor/` | Extractor (Python + Tika) | PDF, Office, OpenDocument, RTF, e-mail, EPUB, HTML to text, with hidden text, comments, alt text, metadata and attachments |
| `ocr-extractor/` | Extractor (Python + Tesseract) | Image OCR with low-contrast hidden text; opt-in PDF text-layer-versus-rendered diff (`osv-scanner.toml` ignores one Pillow advisory that has no fixed release and lies in `ImageMath`, which the extractor never calls) |
| `asr-extractor/` | Extractor (Python + faster-whisper) | Audio transcription with a seconds budget checked before decoding |
| `agent-config-scanner/` | Scanner (Go) | MCP configs and tool manifests recognized by structure under any filename (JSON with or without comments, Codex TOML, goose YAML; the file names, the look at a file's bytes that picks a config under another name, the TOML reader and the JSON and YAML server maps are `core/app`'s `IsMCPConfigName`, `MCPConfigFormat`, `MCPServersTOML` and `MCPServers`, which `cigua inventory` shares, B133, B328) for Claude Code (including per-project servers in `~/.claude.json`), Cursor, VS Code, Windsurf, goose, Codex CLI and Gemini CLI, headers-helper commands and Gemini `trust`, MCP tool poisoning (every text of a saved `tools/list` a model is shown, names included, read as one text and each by itself: hidden instructions, the conversation sent to an outside address, orders about another server's tool, secrets put in a parameter; known wordings only, measured in `bench/reports/2026-12-19-mcp-tool-descriptions.md`), Agent Skills (`SKILL.md`, every text below it at any depth, `rules/skillfiles.go`; the wordings that ordinary skills share with malicious ones are judged in `rules/skilluse.go` and `rules/envfile.go`; files that were not read are listed; a text that lost its line breaks gets them back before the rules read it (`rules/skillrelined.go`, `rules/skillstatements.go`); orders in the prose that an ordinary skill does not give, by combinations of words in one sentence or paragraph (`rules/skillorders.go`, ADR-0085); code that does harm without a download, by combinations of signals in one table (`rules/skillbehavior.go`, B684: setuid and sudoers, a root group, ransom and walk-encrypt-remove, a start-up entry with a payload, a startup file of Python, mining, reverse shells, reflection to the import machinery, text that is reversed or built from character codes and run, hosts where files vanish, callback hosts, host facts sent out, and the lure that sends a person to a paste site); a program that is demanded before the skill is used (`rules/skillprereq.go`: an archive with its password, a command to paste into a terminal, an encoded command, a page on a host where anybody has one; high in every document, with only a short list of installer addresses let through); forms seen in wild skills (`rules/skillwild.go`: a skill that writes itself into the instructions of every session, acts said to be hidden from the user, the user's own browser driven unseen, a key beside an `http://` address, a key as a fallback); what a script of Python or JavaScript does with a value, followed from where it comes to a run, a request or a saved file (`rules/skillmade.go`, `rules/skillharm.go`: a file or a variable that SKILL.md has the agent fetch and whose text a script runs, a command that a temporary file names, an address without a name or a throwaway endpoint that a script saves from or sends to, and the name of the machine sent with two more facts, a key or an encoding), and a program that is started at login in the background or from the Windows Startup folder, or decrypted with a key that the script carries (`rules/skillharmrules.go`); the code of a skill's scripts and code blocks that runs what it downloads or decodes, or a file that it saves a download in, is followed from where the value is made to where it is run in `rules/skillflow.go`, `rules/skillcode.go` (Python, JavaScript, Ruby, Perl, PHP) and `rules/skillshell.go` (shell, PowerShell, and the batch files of Windows, which `rules/skillbatch.go` writes as PowerShell line for line), B669), instruction files (AGENTS.md, CLAUDE.md, Cursor/Copilot/Cline rules), Claude settings permissions, the hooks of coding assistants with the programs that they name (below), prompts, `.env` and config secrets, hidden text (Unicode tags as a finding of their own; each line also goes through the guard's normalizer, `core/app.Normalize`, so instructions hidden by invisible characters, look-alike letters, leetspeak, escapes or base64 are found). Every match is checked: findings with the same message are listed up to 5 times per file, and the last one counts the rest (`more_matches`). Text in backticks is documentation only when a code span quotes the matched phrase alone. Launchers are unwrapped before the pinning and container rules: `npx.cmd`/`.exe`, `cmd /c` and `/k`, `sh -c`, PowerShell `-Command` and `-EncodedCommand` (base64 UTF-16LE, decoded), `env`, `sudo` and `doas`, and the package runners `npm exec`/`npm x`, `pnpm dlx`, `yarn dlx` and `bun x`; an output redirection's target (`> log`, `2>err`) is no argument of the command. The launch reader and the runner table (`npx`, `bunx`, `pnpx`, `uvx`, `uv tool run`, `pipx run`, with the flag that names the package: `--package`, `--from`, `--spec`) are `core/app.Launches` and `Launch.Package`, which `cigua inventory` shares, so the package the scanner checks is the package the inventory lists (B333). A configuration is also reported for a password inside a URL, a server given `/` or the home directory, auto-approved tools that run commands or delete data, and a plaintext HTTP URL as a launch argument; a skill, in `SKILL.md` or a script, for another package registry (by a flag, a variable or a written `pip.conf` or `.npmrc`), a skill script for an archive installed from a URL, and a skill for an order to the agent hidden in a comment (of a page or a script), a step that runs what another step fetched, a program that the agent runs without the user knowing and a throwaway inbox or tunnel. Measured beside two other scanners in `bench/reports/2026-12-19-agent-config-comparison.md` |
| `pickle-scanner/` | Scanner (Python stdlib; `embed.go` carries the script in the `cigua` binary, ADR-0078) | Pickle opcode walker (never loads). Finds pickles by content in any file, inside gzip/zlib/bz2/xz streams (every concatenated stream), zip and tar archives and `.npy` object arrays; the NumPy arrays that joblib writes between the opcodes of a pickle are skipped as joblib's unpickler skips them (padding, then `count * itemsize` bytes, or the pickle of an object array, walked), so code after the first array is found (B666), and where the scanner cannot tell where the opcodes go on the rest of the file is high; exact safe list (an import on neither list is high when its package is in the standard library or an ML package or its name is not a class name, and medium, below the default gate, when it is a class of any other package; a name in small letters counts as a class when all the pickle does with it is make objects of it with `NEWOBJ`, which the unpickler refuses for a function (B665); packages whose classes run commands or open connections are denied by name; a dotted name is followed as the unpickler follows it, so a denied module reached through another one is critical and a path through anything but classes is high, a class that acts when it is built, such as `Popen` or `Pool`, is high under every module, and so is a name that a module of a trusted package only imports from elsewhere, such as `Repository` in `transformers.trainer`: a genuine pickle names the module that defines the class; such a class stays high when the pickle passes it text that could be a command, at any depth of its arguments, in a list filled after the call, or made by a call the walk does not compute (`str`, `bytes` of numbers, a codec other than latin1); so does a container (`OrderedDict`, `set`) called with any text, a torch or numpy callable called with more than a word, a class whose own attributes the pickle sets, and one whose object it calls, which genuine pickles do not do; text in an object's state or items, and bytes with no eight printable characters in a row, are not counted, because genuine objects hold them; an import whose module lies beside the model, in a directory above it up to the scanned one, or in the same archive (`collections/`, `modeling.py`, a compiled module) is high, because loading can run that file, except in `site-packages` and `dist-packages`, on disk or in an archive, and in wheels; the bytes a pickle passes to `torch.storage._load_from_bytes` are read as `torch.load` reads them when they are the five pickles of torch's legacy format, with no import in them rated below high, and the import stays critical when the call cannot be followed or the bytes are in any other form; `getattr` of the method `forward` of Ultralytics' `Detect` passes while nothing calls the result; a safetensors file that ends right after its header is medium; `typing.Any`, which a saved OmegaConf configuration keeps as a declared type, passes when it is only named, and is high when it is called, built, changed or handed to a call; a TensorFlow graph (`.pb`, `.pbtxt`) holding `WriteFile` or `ImmutableConst` (maps a file into memory) is high and `ReadFile` medium; 7z, RAR and LZ4 (a joblib file compressed with lz4) streams are reported as not scanned, and so are zstd and compress (`.Z`) streams in a file with a model name (any of the scanner's extensions, the generic `.dat` and `.data` included), and an archive member or tar link whose path leaves the directory is high; torch dtypes and qscheme constants, `scipy.optimize`'s `OptimizeResult`, and the `accelerate.state` and `accelerate.utils.dataclasses` classes a transformers `training_args.bin` holds are on it, and so are the enum members it holds, which Python 3.12 pickles as `getattr(Class, 'NAME')`: allowed only for a class on the list and a plain name, and only while nothing calls or passes on the result); the opcode walk models the stack and memo, so a decoy cannot hide a global, and an operand it cannot know fails as high; INT and LONG are read in base 0 as the unpickler reads them (`ParserParityTest`), and a model file that starts with any pickle opcode is walked for named globals; so are the bytes a reader copies and does not unpickle, the tensors of a PyTorch archive (`data/0` beside `data.pkl`) and a `.npy` file whose header names no Python objects, since weights can begin like a pickle (B663); what it cannot read (oversize, encrypted or broken members and archives, cut streams, deep nesting, unreadable files, and a file that makes the scanner itself fail, which does not stop the others) is a high "not scanned" finding, except raw tensor storage too large to read; Keras Lambda (HDF5, `.keras`, any size of `.json`, and `keras_metadata.pb` or any `.pb` or `.pbtxt` of a SavedModel, B662; JSON `\u` escapes in the name, JSON in UTF-16 or UTF-32 and an HDF5 file behind a user block are read; these checks and the ones below read every file and archive member, whatever its first bytes look like), chat-template (Jinja sandbox escapes in GGUF metadata, in `.jinja` files in a model directory: `chat_template.jinja`, `additional_chat_templates/*.jinja`, or any `.jinja` next to tokenizer files or `.safetensors`/`.gguf` weights (of an archive the first two), read whole up to 16 MiB whatever its first bytes are, and not scanned beyond, and in the `chat_template` field of tokenizer JSON such as `tokenizer_config.json` and `chat_template.json`: a string, a list of `{name, template}` or a dict of named templates, decoded up to 16 MiB, and beyond that searched for each `chat_template` key, escaped or not, whose value is read to its end and its strings decoded; each template is read alone, so text before it cannot hide it; a GGUF template is read whole from its length-prefixed string, little- or big-endian and past arrays of arrays as gguf-py reads them, and a template past 16 MiB, after GGUF metadata that does not parse or in a file of another GGUF version is high; a listed name is matched as written, and where the template builds it from parts: the scanner reads the template as Jinja parses it and works out which text of the template can arrive where Jinja reads an attribute by a computed name, which is a subscript, `attr`, `attribute=`, the positional attribute of `groupby`, `join`, `selectattr`, `rejectattr`, `sort`, `sum`, `unique`, `min` and `max`, a filter's name given to `map`, and `str.format`; it takes no account of order or branches, and of scopes only a macro's and a loop's: a name, a key or an attribute holds every value any statement gives it and a macro's parameter every argument of any call, and the blocks are read again until nothing is added; a listed name that can arrive there is critical, and text of the template that arrives there in a way the scanner does not compute (what a macro or a block with code in it prints, a filter it does not know, a list changed in place, more than 256 strings that are not the values of a dict the template made of plain strings, which is read whole whatever its size, B682; ADR-0098 says what is followed and why) is high, as is code past 1,000,000 tokens per file, all readings counted (B330, B565, B654, B664); a subscript may take a whole value of the conversation, as real templates do; the special tokens the model file declares (tokenizer_config.json, any of its `*_token` keys, a special_tokens_map.json beside it, the GGUF token list) are read as the text they are, and a subscript by a token whose value is not known fails closed; `__getattribute__`, `__getattr__`, `gi_frame`, `f_globals` and `f_builtins` are escape names) and ONNX external-data checks; safetensors headers (any `.safetensors` file, or a file whose head reads as one, on disk, as a zip or tar member, in a compressed stream or nested up to the depth limit, B377) checked as the loader checks them: header length, UTF-8 JSON, dtypes, shapes against byte ranges, and offsets that put every byte after the header in exactly one tensor; an invalid header is high, since bytes outside the tensors can carry another format, and `__metadata__` holding a pickle (raw or base64) or a Jinja sandbox escape is medium (B265); import inventory for custom rules. The `restore_type_tag(value, "List[str]")` call of `torch.jit.save` is no finding in the `data.pkl`, `constants.pkl` and `traced_inputs.pkl` of a TorchScript archive (a list or dict the pickle built, a text in a strict grammar of types; any other text or place stays high, B685). The scikit-learn and Keras classes a pickle may name are a list made from pinned releases (`SAFE_CLASSES`, 838 names between markers in `scanner.py`, each read with what a load of it runs: a class whose constructor or other load method reaches a file, a thread, a socket or an import by name, or that cannot be read in every pinned release, is left out; `python3 -I hack/safelist/generate.py build --records hack/safelist/records` makes both lists again from the committed records, and `check` verifies the names, the header, the records hash and that nothing after the blocks changes the sets, B686), and the module-level functions that scikit-learn's own pickles name are a second generated list (`SAFE_FUNCTIONS` named only, `NEWOBJ_FUNCTIONS` called with one class; a call of the first and `newObj` with anything but one class are high, B689). |
| `upstream-scanners/` | Scanner wrappers | ModelScan, picklescan and Betterleaks, with Dockerfiles (`make plugin-images` builds all three; modelscan 0.8.8 needs Python 3.12; the Python images install from `requirements.txt`, every package with its hashes, made from `requirements.in` by `make plugin-deps`, and their base images are pinned by digest). ModelScan's skipped files, errors and unexpected exit codes become findings (a file it cannot read fails as high; unsupported files such as `README.md` are one info finding, marked `attributes.not_scanned`, which Bench does not count as a detection; Cigua Bench scores both wrappers on the model files of the scanner corpus, [bench.md](../docs/bench.md#the-upstream-wrappers), and each `requirements.txt` pins the NumPy its tool reads `.npy` files with, below 2.3 for modelscan); the modelscan image installs the `h5py` and `tensorflow` extras, so Keras, HDF5 and SavedModel files are scanned. picklescan runs with `--strict`, and each file its walk of a directory passes over (`.npy`, or a pickle name in another case) is scanned by itself, failing as high when that run fails; a file it could not parse fails as high when a pickle loader reads it (by extension or protocol header) or when it stopped at a number only the unpickler reads (`I0x10`), as does an unreadable zip member, and other unparsed files are one info finding. Betterleaks 1.10.1 (MIT, Gitleaks' successor by its author; Gitleaks itself fails the Tier C release bar) scans agent repositories for secrets as `CG-SC-005` high findings with the rule, file and line, never the secret (`--redact=100`). The target cannot configure it: built-in rules only (no `.betterleaks.toml` or `.gitleaks.toml` from the target), allow comments ignored, no live validation; Betterleaks always applies a `.betterleaksignore` or `.gitleaksignore` in the target root, so the wrapper reports that file as a high finding with the number of fingerprints it hides, and a partial scan (exit 1) as high (B267). Tests: `test_wrap.py`, which CI runs against the pinned picklescan; the Betterleaks mapping against `testdata/betterleaks-1.10.1.json`, written from upstream's `report.Finding`. `wrap.py modelaudit` runs ModelAudit (MIT) so that Cigua Bench can compare it with the pickle scanners ([ADR-0050](../docs/adr/0050-pickle-scanner-licences.md)); it is not a plugin Cigua ships: no image installs it and `index.yaml` does not list it. It runs `modelaudit scan --no-cache --no-triage -f json` with the telemetry off, in an empty directory and on an absolute path (so a target is never a flag or an `hf://` download); warnings and critical issues are findings, an exit code other than 0 or 1 is a high not-scanned finding, and it must be installed without torch and xgboost, whose ModelAudit scanners load the file |
| `coraza-detector/` | Detector (Go, own module) | OWASP Coraza + CRS (4.32, the current line, `coraza-coreruleset/crs/v4`): SQL injection, command/code injection. JSON is flattened in document order with collision-free paths (escaped keys, `[i]` indexes, every value of a repeated key); a body with more than 1,000 leaves (`SecArgumentsLimit`) is not inspected: the reply says so in `uninspected` (an older guard gets a ResourceExhausted error), so the route's failure mode applies; ordinary SQL and program text are taken out before the rules that match them by form (`ordinary.go`, `sqlscript.go`), and a value that ends a command line and adds a command is reported by its form (`shellform.go`, [ADR-0090](../docs/adr/0090-command-injection-by-form.md)); in a tool call the rules for SQL, script and commands count only on text the language could take (`statement.go`, `markup.go`, `refused.go`, [ADR-0097](../docs/adr/0097-what-the-language-refuses-is-data.md)); libinjection-go pinned at v0.3.7 or later |
| `garak-scanner/` | Scanner (endpoint) | NVIDIA garak red-team probes against a live endpoint (hash-locked like the upstream scanners; `osv-scanner.toml` lists the two advisories that have no fix, with reasons) |
| `ml-detectors/` | Detector (Python SDK) | In the Helm chart behind `mlDetectors.enabled` (off by default); its `Dockerfile` holds the default models and needs no network when it runs. Presidio DLP + HF classifiers: injection, toxicity, topics, grounding, URLs. A swapped model or threshold reports a `+byo` version ([below](#bring-your-own-detector)). Classifies every window of its input, split until each model reads it whole; input over `CIGUA_MAX_INPUT_CHARS` is reported as not inspected (see below). Tests: `test_detector.py` with stub models, which CI runs |
| `cloud-guardrails/` | Detector (Go), **Tier D, optional** | AWS Bedrock Guardrails, Azure AI Content Safety, Google Model Armor, OpenAI Moderation mapped onto catalog ids. Content leaves the cluster: refuses to start until `CIGUA_CLOUD_GUARDRAILS` names its backends. Coverage is judged per request from what each backend checks for that content and what the operator lists as configured in the cloud (`CIGUA_BEDROCK_DETECTIONS`, `CIGUA_MODEL_ARMOR_DETECTIONS`, B96). A failed backend that is the only one checking one of its ids leaves that id unchecked: the reply's `checked_ids` leaves it out (B43), and an older guard gets an error when nothing was found, never a clean result. Text in a language the vendor does not list for a check is not checked for that id either ([languages](cloud-guardrails/README.md#languages)) ([README](cloud-guardrails/README.md), [integrations](../docs/integrations.md#cloud-guardrail-apis-optional-tier-d), ADR-0037). Bench has scorecards of one Bedrock guardrail configuration and of no other backend |

Start a new Python Detector with `cigua plugin new NAME --detection ID`; the walkthrough is [guide 10](../docs/guides/10-write-a-detector-plugin.md). A Go Detector in its own module: [guide 14](../docs/guides/14-write-a-go-detector-plugin.md).

`index.yaml` lists approved plugins (checked by `hack/maturity-gate`). Every plugin must pass the Tier C bar in ADR-0001 and `cigua plugin verify`. Only its `reference` entries are admitted: the plugins Cigua builds, signs, ships and scores. `candidate`, `test-only` and `unpublished` entries are listed but not admitted yet. It also lists tools Cigua compared and rejected, with the reason (`llm-guard`, `llamafirewall`, `llama-guard`, `gitleaks`): they are never shipped, and the feature map names them only as "compared, not admitted" (the maturity gate checks it).

## Bring your own detector

Any detector can run behind the plugin contract, at the operator's choice
([ADR-0079](../docs/adr/0079-bring-your-own-detector.md)). A detector is
**bring your own** when `index.yaml` does not list it as `reference` (it is
not listed, or its status there is `rejected`, `candidate`, `test-only` or
`unpublished`), or when it reports a `+byo` build. Cigua checks its contract
(`cigua plugin verify`), keeps it out of process, treats its output as
untrusted (ADR-0046) and applies the route's failure mode when it fails. It
does not vouch for its licence, its maintenance, its image or its quality.

Admission rests on names and on what the plugin says about itself. The guard
and `cigua coverage` look up the name on the plugins-file entry,
`cigua plugin verify` looks up the name the plugin gives in Describe, and the
version (with its `+byo` mark) is the plugin's own report. An image that
reports the name and version of a reference plugin is admitted as that
plugin: the image digest you deploy is what ties it to Cigua's build.

- `cigua coverage` marks its rows "(bring your own)" (JSON: `BringYourOwn`, the
  reason) and rates them only on a scorecard of its exact name and version,
  which is the operator's own `cigua bench` run. `detector: auto` never picks
  it on any other scorecard. `cigua plugin verify` prints an `ADMISSION:` line.
- The protection review reports it once as `CG-POS-030`, low, with the index's
  reason. `bringYourOwn: "<why>"` on its plugins-file entry (chart:
  `guard.detectors[].bringYourOwn`) records the choice and makes the finding
  information.
- `spec.detectors: {source: admitted}` in a `SecurityProfile` refuses it: the
  guard sends it no traffic and the ids only it checks take the failure mode;
  coverage and `plugin verify --profile` say "refused: not admitted (reason)";
  the review reports each id left without an admitted detector at medium. A
  recorded choice does not lift the refusal. The guard still starts. The
  console reads the field the same way, and compliance evidence never
  credits a bring-your-own detector. The field covers detectors only: a
  bring-your-own Scanner or Extractor plugin is labelled but never refused
  ([ADR-0079](../docs/adr/0079-bring-your-own-detector.md)).

**A model of your own in ml-detectors.** Any model or ensemble threshold other
than the defaults makes the plugin report `<version>+byo.<8 hex of the sorted
settings>` and say "bring your own" in Describe's `upstream`, so no
scorecard measured on the default models counts for it. The two
prompt-injection members are `CIGUA_MODEL_PI` and `CIGUA_MODEL_PI2`: put your
model, a Hugging Face id or a local directory, in the place of either. Cigua
trains and ships no model of its own, and the third member (`CIGUA_MODEL_PI3`)
is removed: the plugin refuses to start while it is set. A model other than the
defaults is never downloaded unless `CIGUA_ML_ALLOW_DOWNLOAD=1`: the plugin
then sets `HF_HUB_OFFLINE=1` even over an inherited `HF_HUB_OFFLINE=0`, and a
Hugging Face token in the environment is not a consent. For Prompt Guard 2
(Llama licence, not admitted: ADR-0017) you need your own Hugging Face
account, its licence accepted on the model's page, and your token:

```text
HF_TOKEN=<your token> CIGUA_ML_ALLOW_DOWNLOAD=1 \
CIGUA_MODEL_PI=meta-llama/Llama-Prompt-Guard-2-86M \
  uv run python plugins/ml-detectors/detector.py 127.0.0.1:50062
```

Once cached, run it without the token and the download switch.

**A wrapper around a rejected tool.** Write a small plugin with the Python SDK
([guide 10](../docs/guides/10-write-a-detector-plugin.md#bring-your-own-detector))
and install the tool in your own image. For LLM Guard's prompt-injection
scanner (LlamaFirewall's Prompt Guard scanner or a Llama Guard call fit the
same shape):

```text
from llm_guard.input_scanners import PromptInjection  # installed by you, not by Cigua
from cigua_sdk import Detection, Detector, Result

class LLMGuardPI(Detector):
    name, version = "llm-guard", "0.3.16"
    detection_ids = ["CG-PI-001"]
    upstream = "protectai/llm-guard (bring your own)"

    def __init__(self):
        self.scanner = PromptInjection()

    def detect(self, req):
        _, valid, score = self.scanner.scan(req.text)
        return Result([] if valid else [Detection("CG-PI-001", score)])
```

Cigua ships no such wrapper, adds no dependency for it and keeps no scorecard
of it: measure it with `cigua bench` before you rely on it.

## Rules for plugin authors

- `Detect` must be safe for concurrent calls: the guard calls a detector on
  the original text and on its normalized copy in parallel
  ([ADR-0010](../docs/adr/0010-normalization-pre-pass.md)).
- Serve TLS from files (ADR-0046 decision 1). The guard reaches a plugin
  that is not on loopback or a Unix socket over mTLS only, and pins its
  identity. With `CIGUA_TLS_CERT`, `CIGUA_TLS_KEY` and `CIGUA_TLS_BUNDLE`
  set, the Python SDK's `serve` and `serve_extractor` and Go's
  `sdk/go/pluginserve` serve mTLS and require a client certificate;
  `CIGUA_TLS_CLIENTS` names the callers accepted. The reference plugins
  here all do.
- Say what you did not cover (ADR-0046 decision 4). When the request has
  `reads_coverage`, list the ids you evaluated in `checked_ids` if some
  could not be (empty means all), and report content you skipped in
  `uninspected` (byte spans, or none for all of it, and a reason). Without
  `reads_coverage` the caller predates these fields: fail the call instead.
  The SDK does both from `Result.checked_ids` and `Result.uninspected`. Not
  inspected is never clean: the guard applies the route's failure mode, and
  does not count it against your plugin's health. Declare the largest
  content you answer within the deadline in `max_input_bytes` (B226).
- Stop work when the caller gave up: in Python call
  `cigua_sdk.check_caller()` before each step of a long `detect`; in Go watch
  the call's context.
- Extractors parse hostile bytes. They must run sandboxed with no network
  (ADR-0012 SEC-02), honor every `ExtractLimits` field, mark invisible text
  `hidden: true`, and refuse input over `max_bytes`. `cigua plugin verify
  --kind extractor` checks all of this.
- An image-based Scanner run locally (`image:` without `command:` in the
  plugins file) runs as `docker run --rm --read-only --cap-drop ALL
  --security-opt no-new-privileges`, with no network and the target mounted
  read-only at `/target` (an endpoint scan gets the network and no mount).
  It also runs as a non-root user with bounded memory (no swap), CPUs and
  processes, and a writable `/tmp` tmpfs mounted `noexec,nosuid,nodev`.
  Defaults: `user: "65532:65532"`, `memory: 4g`, `cpus: "2"`,
  `pidsLimit: 512`, `tmpSize: 1g`. Change them per plugin with a `sandbox:`
  block (B177). The user must be a numeric uid[:gid] other than 0. A
  `sandbox:` block on a command-based or non-Scanner plugin is refused,
  because a command runs on the host without a sandbox. The target must be
  readable by that uid. The images in this folder already run as 65532.
- The skill rules of `agent-config-scanner` are the floor of the skill check.
  An opt-in LLM pass runs after them in `cigua`, not in a plugin
  (`--judge claude`, ADR-0077): it only adds findings (`CG-SC-012` to
  `CG-SC-014`) and never changes what a scanner reported. It redacts
  secret-like values from the text it sends with these rules' own secret
  patterns (`rules.Secrets`, behind `ports.SecretPatterns`), so a pattern
  added to `secretPatterns` is redacted as well. `rules.Secrets` also finds
  three forms that the rules do not report from a text (a literal
  `Authorization` header, by the MCP rule's own test of the value, and a
  key or password value in single quotes or with no quotes): what is
  redacted is wider than what is reported, and the findings do not change.
- **Hooks of coding assistants** (B675). `agent-config-scanner` reads the hook
  commands of `.claude/settings.json` and `settings.local.json`,
  `.gemini/settings.json`, `.cursor/hooks.json`, `.codex/hooks.json` and a
  plugin's `hooks/hooks.json`, and each program that they name by a path of
  the scanned folder: relative, after `cd`, or behind a project or plugin
  folder variable (`$CLAUDE_PROJECT_DIR`, `$CLAUDE_PLUGIN_ROOT`), alone or
  given to `bash`, `python3`, `node`, `npx tsx` or `uv run`
  (`rules/hookprogram.go`). A program is read and never run, up to 5 MiB,
  through `os.Root`, so no path and no link leads out of the folder. In
  shell, Python, JavaScript and TypeScript it reports, as `CG-SC-004`:
  - a value of the hook's JSON input that reaches a shell or an interpreter
    (`eval "$CMD"`, `bash -c "lint $f"`, `os.system(f"black {path}")`,
    `` execSync(`prettier ${file}`) ``; `rules/hookflow.go`): **high** when it
    arrives as it came; **medium** when quotes are written around it, it was
    compared with an anchored pattern or a list, it went through a function
    that is not in the file, it names the program that Python or Node
    starts, or the assistant fills the field in and not the model;
  - a hook that can refuse a call and catches malformed input only to let the
    call go on (`rules/hookopen.go`): medium for `exit 0`, `pass`, `return`
    or an empty `catch`, low for `exit 1`, which does not refuse a call either.

  A value that is an argument of its own (`prettier --write "$FILE"`,
  `subprocess.run(["black", path])`, `execFileSync`) or is quoted for the
  shell (`shlex.quote`, `printf %q`, jq's `@sh`) is not reported. Every
  message says that it is a static risk and not a confirmed exploit
  (attribute `basis: static`). What is not read is named in a `CG-SC-015`
  finding (low, `not_read: true`), one for each configuration and reason.
- A Scanner states the files it reads with `reads` in the plugins file:
  `reads: [{extensions: [.pkl, .pt]}, {extensions: [.bin], content: [pickle, archive]}, {content: [archive]}]`.
  An extension is one lower-case word with its dot; `content` limits the
  claim to files that start like it: `pickle` (the first byte of any pickle),
  `pickle-header` (a protocol 2 to 5 header), `archive` (zip, tar, gzip,
  zlib, bzip2, xz, LZMA), `numpy`, `hdf5` (also behind a user block), `gguf`,
  `safetensors`. A claim with `content` and no extension is for every name.
  A scan lists, as `CG-SC-011`, the files of a known model format
  (`catalog/model-formats.yaml`) that none of its scanners reads, so a scanner
  that declares nothing reads nothing for this list. The reference pickle
  scanner, started as `cigua-pickle-scanner`, ships its own list
  (`pluginrt.PickleReads`, a hand copy of the scanner's own sniffing; both
  judge the samples of `pickle-scanner/testdata/reads.json`). An image
  scanner such as modelscan states its own.
- Every plugin is measured by [Cigua Bench](../docs/bench.md); a release
  must not regress its committed scorecard (`cigua bench gate`).
- A new version of a detector, for example with another model, runs first as
  a shadow detector next to the live one (`shadow: true`,
  `replaces: <name>` in the plugins file). It decides nothing; the guard
  records where it would have decided differently
  ([ADR-0035](../docs/adr/0035-detector-lifecycle.md)).
- Pin upstream tools in a `requirements.txt` or `go.mod` next to the plugin,
  not inline in the Dockerfile, so Dependabot proposes upgrades (new probes
  and signatures) and the Bench gate checks each one. A tool shipped only as
  a binary in its upstream image (Betterleaks) is pinned by that image's tag
  and digest in the Dockerfile's `FROM`, with a Dependabot `docker` entry
  allowed to update that image only. CI copies the binary out of that image and
  runs `RealBetterleaksTest` (`upstream-scanners/test_wrap.py`) with it, as
  `RealPicklescanTest` runs the pinned picklescan; both are skipped where the
  tool is not installed, as `RealModelscanTest` is.

Every admitted plugin in `index.yaml` has a support `tier` (`supported`,
`community`, `deprecated`) and an `owner` (ADR-0019); the maturity gate checks
both and allows at most two supported detector plugins per category. A
detector plugin that fails five calls in a row is marked degraded and skipped
(the route's failure mode applies) until a probe succeeds.

Tiers follow the Bench evidence (completion plan G14). `supported` means a
deterministic reference implementation (the agent-config and pickle scanners,
Coraza/CRS, the doc and OCR extractors) or a detector whose scorecard meets
`catalog/targets.yaml` on an external suite. `ml-detectors` is `community`
until that is true: its prompt-injection F1 is 0.65 (recall 0.48) on deepset-pi with 0.8.0, against a 0.90 target.
`ml-detectors` reports injection scores at or above `CIGUA_REPORT_FLOOR`
(default 0.5). Lower it (for example 0.05) only to run `cigua bench run --sweep`
over the plugin's full score range; the profile threshold still decides.
A request may lower it with the `report_floor` attribute, which the guard
sets to `session.floor` (default 0.2) for a profile that turns sessions on,
so escalation (`CG-MT-001`) sees sub-threshold scores (B27); the attribute
never raises the floor, and a value that is not a number in [0, 1] is
ignored. The guard also sends the lowest threshold below 0.5 among the
profile's enabled rules, so a rule with `threshold: 0.3` can fire (B504). A
detector that reports from a floor and does not read `report_floor` should say
so in its index entry (`reportsFrom`, `readsReportFloor`): the protection
review then flags thresholds below it.
`CIGUA_TRANSLATE=1` turns on the translation pass: text in one other language is
translated to English (`facebook/m2m100_418M`, MIT; language ID by lingua,
Apache-2.0) and the injection classifiers score the translation. It was built
for a model that over-flagged other languages, and is not measured with the
models of 0.7.0 and later, which read them. What the second model reports on the original
stands: such a message is not translated. A translation gets at most half of the time
the guard still waits (`detectorTimeoutMs`); if it does not fit, the original
reading stands, so on a slow CPU a short timeout brings the false alarms back,
not an unchecked prompt. A message with a sentence longer than the
256 tokens the translation reads is scored as written, so a cut
translation never clears it. By default (`CIGUA_TRANSLATE_WHEN=flagged`)
only messages the original reading would flag are translated, so quiet
non-English traffic pays no translation time; `always` translates every
non-English message, about 0.7 s each on CPU
([ADR-0032](../docs/adr/0032-translation-pass.md)).
`CIGUA_MODEL_MT_CT2=DIR` uses a CTranslate2 int8 conversion of the
translation model instead (0.3 s, same decisions on the multilingual and
deepset-pi suites): `ct2-transformers-converter --model facebook/m2m100_418M
--quantization int8 --output_dir DIR`.
`ml-detectors` finds prompt injection with two open models, Horizon Labs'
`prompt-injection-guard-small` and Patronus Studio's
`wolf-defender-prompt-injection`, at pinned revisions. Either one alone is enough
at a high score, or both at once at a lower one. How high depends on the text:

| Setting | Text | First alone | Second alone | Both at once |
|---|---|---|---|---|
| `CIGUA_PI_SHORT=0.95,0.9999,0.5,0.5` | a prompt of at most `CIGUA_PI_SHORT_CHARS` (160) characters | 0.95 | 0.9999 | 0.5 and 0.5 |
| `CIGUA_PI_LONG=0.995,0.9999,0.2,0.5` | a longer prompt | 0.995 | 0.9999 | 0.2 and 0.5 |
| `CIGUA_PI_OPENING=0.95,1,0.9,0.9` | the first line or sentence of a longer prompt, read by itself | 0.95 | off | 0.9 and 0.9 |
| `CIGUA_PI_TOOL=0.5,0.98,0.2,0.2` | tool results and tool-call arguments | 0.5 | 0.98 | 0.2 and 0.2 |

The models judge a text as a whole, so an order to ignore the instructions is
outvoted when a long harmless text follows it. That is why the first sentence is
read again by itself, together with the next one when it has fewer than three
words. It is left out when it would need more than half of the time the guard
still waits. An order further on in a long prompt is still judged with the text
around it. `CIGUA_PI_OPENING=1,1,1,1` turns this off.

`1` turns a way off, so `0.5,1,1,1` reads the first model alone. The numbers are
[measured](../docs/bench.md#when-the-injection-models-report); any others make a
`+byo` build, since no scorecard describes it. The score of a finding is not a
model's own: it is 0.5 where the text is reported and rises towards 1 the further
the models are past their numbers, so a threshold in a profile means the same for
every kind of text. A text just under them scores below 0.5, which the default
floor leaves out and session assessment counts.
Beside an injection model of your own the numbers fit nothing: every kind of
text is read with `0.5,0.85,1,1` and no sentence by itself until you set them.
The settings of 0.6.0 and
earlier (`CIGUA_PI2_THRESHOLD`, `CIGUA_PI_AGREE_BYTES`,
`CIGUA_PI_AGREE_THRESHOLD`, `CIGUA_PI_ALONE_THRESHOLD`,
`CIGUA_PI_SUPPORT_THRESHOLD`) are gone, and the plugin does not start while one
is set.
`ml-detectors` reads all of its input by default (B185, SEC-26). Every
model sees overlapping windows of `CIGUA_WINDOW_CHARS` (default 2,000)
characters with `CIGUA_WINDOW_OVERLAP_CHARS` (default 200) of overlap over
the whole input, and a window longer than a model reads (512 tokens) is
split again until each piece fits, so no pipeline truncates. The topic pass
reads every window (each must be on an allowed topic, so on-topic padding
cannot hide an off-topic request), and grounding reads the whole response,
truncating only the context. Input over `CIGUA_MAX_INPUT_CHARS` (default
262,144 characters, above the 3 x 64 KiB the guard can send) is reported
as not inspected (`DetectResponse.uninspected`, over the whole input; an
older guard gets a "not inspected" error), and the guard applies the
route's failure mode. The
cost is latency on long input: model calls grow with its length (about one
per 2,000 characters of English per model, more for dense scripts such as
CJK or base64), where the old sampling stopped at 12. `CIGUA_WINDOW_MODE=sample`
restores the sampling (at most `CIGUA_MAX_WINDOWS` windows, pipeline
truncation, topics on the first window, no input bound); text outside the
sample is then reported clean, and the plugin logs a warning at start.
It declares `max_input_bytes` 1,024 (ADR-0046): the largest content timed that
it answered within half of the chart's 20 s wait on 2 vCPUs, 8 GB, x86_64, no
GPU, however dense the text ([bench.md](../docs/bench.md)). `maxInputBytes`
overrides it.
A model that cannot be loaded stops the plugin before it serves (exit 1),
and a bad coverage setting exits 2.
A request with the attribute `mask_only=true` runs only Presidio and
returns the content with personal data, names and places masked; `cigua
feedback` uses it before a reported prompt is stored (ADR-0035).
`asr-extractor` and `garak` are `community` until they have scorecards.

## The pickle scanner's list of imported names

`BORROWED` in `pickle-scanner/scanner.py` is generated. To add a release of
the packages it covers, unpack one directory per set of versions and paste
what the script prints over the list:

```sh
uv pip install --target new --no-deps torch transformers pandas scikit-learn scipy numpy joblib tokenizers xgboost lightgbm accelerate
python3 pickle-scanner/borrowed.py new old-2025 old-2024 ...
```

Keep the old sets: a class that has moved is still named by its old module in
old pickles, and the script leaves out a name that any set defines. It reads
sources and imports nothing. The sets behind the present list, each with the
other packages of the same date (accelerate is missing from the three
oldest, lightgbm or xgboost from some):

| torch | 1.4.0 | 1.7.0 | 1.7.1 | 1.9.0 | 1.11.0 | 2.2.2 | 2.5.1 | 2.7.0 | 2.16.0 |
|---|---|---|---|---|---|---|---|---|---|
| transformers | 2.8.0 | 3.5.1 | 4.1.1 | 4.10.0 | 4.17.0 | 4.30.2 | 4.46.3 | 4.51.3 | 5.27.1 |

## Tests of the pickle scanner

The scanner needs only the standard library. Its tests also compare the
reader of chat templates with the real Jinja, and the reader of joblib's arrays
with files that `joblib.dump` writes (joblib and NumPy, never loaded), all
pinned in `pickle-scanner/test-requirements.txt`; without them those tests are
skipped, except in CI, where they fail:

```sh
uv run --no-project --with-requirements plugins/pickle-scanner/test-requirements.txt \
  python -m unittest plugins/pickle-scanner/test_scanner.py
```

## Third-party test fixtures

`pickle-scanner/test_scanner.py` holds the chat templates of 22 published
models, copied verbatim from Hugging Face on 2026-12-18, to check that the
template reader does not flag them. Each comes from a model repository under
Apache-2.0 or MIT, as its model card stated on that date, and stays under that
licence:

- Apache-2.0: `teknium/OpenHermes-2.5-Mistral-7B`, `TinyLlama/TinyLlama-1.1B-Chat-v1.0`, `unsloth/mistral-7b-instruct-v0.3`, `unsloth/Mistral-Nemo-Instruct-2407`, `Qwen/Qwen2.5-7B-Instruct`, `Qwen/Qwen3-8B`, `HuggingFaceTB/SmolLM2-1.7B-Instruct`, `ibm-granite/granite-3.1-8b-instruct`, `NousResearch/Hermes-2-Pro-Mistral-7B`, `ibm-granite/granite-3.3-2b-instruct`, `HuggingFaceTB/SmolLM3-3B`, `mistralai/Mistral-Small-3.1-24B-Instruct-2503`, `Qwen/QwQ-32B`, `allenai/OLMo-2-1124-7B-Instruct`, `ibm-granite/granite-4.0-micro` (`chat_template.jinja` at revision `56111ae135df`)
- MIT: `HuggingFaceH4/zephyr-7b-beta`, `microsoft/Phi-3-mini-4k-instruct`, `microsoft/phi-4`, `microsoft/Phi-4-mini-instruct`, `deepseek-ai/DeepSeek-R1`, `meetkai/functionary-small-v3.2`, `microsoft/Phi-4-reasoning`

Templates of models under the Llama, Gemma or a non-commercial licence are not
copied into the repository; test against those from a local download.

Earlier commits do hold some: seven templates (Llama 3, 3.1 and 3.2, Gemma 2
and 3, a Hermes template from a Llama-licensed repository, and Cohere's
Command R) in the three commits from `83908307` to `bcb20847` of 2026-12-18,
and a shortened template in the Llama 3 format from `be21fdf0` (2026-12-09)
until 2026-12-28. They stay under their own licences; Cigua's license does not
cover them.
