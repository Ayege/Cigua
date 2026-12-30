package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// hookSettings is a Claude Code settings file with one hook for each command.
func hookSettings(event string, commands ...string) string {
	var hooks []string
	for _, c := range commands {
		hooks = append(hooks, `{"type":"command","command":`+quoteJSON(c)+`}`)
	}
	return `{"hooks":{"` + event + `":[{"matcher":"Bash","hooks":[` + strings.Join(hooks, ",\n") + `]}]}}`
}

func quoteJSON(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func scanFiles(t *testing.T, files map[string]string) []Finding {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, dir, files)
	fs, err := ScanPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

// scanProgram scans a repository whose only hook runs the program.
func scanProgram(t *testing.T, event, name, source string) []Finding {
	t.Helper()
	run := map[string]string{".sh": "bash", ".py": "python3", ".js": "node", ".mjs": "node", ".ts": "npx tsx"}[filepath.Ext(name)]
	return scanFiles(t, map[string]string{
		".claude/settings.json": hookSettings(event, run+` "$CLAUDE_PROJECT_DIR"/.claude/hooks/`+name),
		".claude/hooks/" + name: source,
	})
}

// inProgram are the findings whose place is the program and not the settings.
func inProgram(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if !strings.HasSuffix(f.Location, ".json") {
			out = append(out, f)
		}
	}
	return out
}

// riskyHooks run a value of the hook's JSON input as a command or as code.
var riskyHooks = []struct {
	name, file, source, severity string
	line                         int
}{
	{"eval of a field", "x.sh", "#!/bin/bash\nINPUT=$(cat)\nCMD=$(echo \"$INPUT\" | jq -r '.tool_input.command')\neval \"$CMD\"\n", sevHigh, 4},
	{"a shell given a script made of a field", "x.sh", "file=$(jq -r .tool_input.file_path)\nbash -c \"prettier --write $file\"\n", sevHigh, 2},
	{"a field piped into a shell", "x.sh", "jq -r '.tool_input.command' | sh\n", sevHigh, 1},
	{"read, then eval", "x.sh", "read -r line\nif true; then\n  eval \"lint $line\"\nfi\n", sevHigh, 3},
	{"through a function", "x.sh", "INPUT=$(cat)\nfield() { echo \"$INPUT\" | jq -r \"$1\"; }\nf=$(field .tool_input.file_path)\nsh -c \"lint $f\"\n", sevHigh, 4},
	{"xargs writes the field in a script", "x.sh", "jq -r .tool_input.file_path | xargs -I{} sh -c \"lint {}\"\n", sevHigh, 1},
	{"Python code made of a field", "x.sh", "F=$(jq -r .tool_input.file_path)\npython3 -c \"\nimport os\nprint(os.stat($F))\n\"\n", sevHigh, 2},
	{"a here-document that is Python", "x.sh", "INPUT=$(cat)\npython3 - <<EOF\nimport json\nd = json.loads($INPUT)\nEOF\n", sevHigh, 2},
	{"the field is the command", "x.sh", "CMD=$(jq -r .tool_input.command)\n$CMD\n", sevHigh, 2},
	{"in quotes of the inner shell", "x.sh", "f=$(jq -r .tool_input.file_path)\nbash -c \"prettier --write '$f'\"\n", sevMedium, 2},
	{"after an anchored check", "x.sh", "f=$(jq -r .tool_input.file_path)\n[[ \"$f\" =~ ^[a-z./]+$ ]] || exit 2\nbash -c \"prettier $f\"\n", sevMedium, 3},

	{"os.system", "x.py", "import json, sys, os\ndata = json.load(sys.stdin)\npath = data['tool_input']['file_path']\nos.system(f\"black {path}\")\n", sevHigh, 4},
	{"shell=True", "x.py", "import json, sys, subprocess\ndata = json.load(sys.stdin)\npath = data.get('tool_input', {}).get('file_path', '')\nsubprocess.run('black ' + path, shell=True, check=False)\n", sevHigh, 4},
	{"through functions", "x.py", "import json, sys\nfrom subprocess import run as go\ndef sh(cmd):\n    return go(cmd, shell=True)\ndef read():\n    return json.loads(sys.stdin.read())\ndef main():\n    d = read()\n    sh('black %s' % d['tool_input']['file_path'])\nmain()\n", sevHigh, 4},
	{"eval in Python", "x.py", "import json, sys\nd = json.load(sys.stdin)\nprint(eval(d['tool_input']['expr']))\n", sevHigh, 3},
	{"a list that starts a shell", "x.py", "import json, sys, subprocess\nc = json.load(sys.stdin)['tool_input']['command']\nsubprocess.run(['bash', '-c', c])\n", sevHigh, 3},
	{"quotes in Python", "x.py", "import json, sys, os\np = json.load(sys.stdin)['tool_input']['file_path']\nos.system(f\"black '{p}'\")\n", sevMedium, 3},

	{"execSync", "x.js", "const { execSync } = require('child_process');\nconst input = JSON.parse(require('fs').readFileSync(0, 'utf8'));\nexecSync(`prettier --write ${input.tool_input.file_path}`);\n", sevHigh, 3},
	{"events", "x.js", "const cp = require('node:child_process');\nlet data = '';\nprocess.stdin.on('data', (c) => { data += c; });\nprocess.stdin.on('end', () => {\n  const { tool_input: { file_path } } = JSON.parse(data);\n  cp.exec('eslint --fix ' + file_path);\n});\n", sevHigh, 6},
	{"spawn with a shell", "x.mjs", "import { spawnSync } from 'node:child_process';\nlet s = '';\nfor await (const chunk of process.stdin) s += chunk;\nconst f = JSON.parse(s).tool_input.file_path;\nspawnSync('eslint', ['--fix', f], { shell: true });\n", sevHigh, 5},
	{"new Function", "x.ts", "import { readFileSync } from 'fs';\nconst input = JSON.parse(readFileSync('/dev/stdin', 'utf8'));\nnew Function(input.tool_input.code)();\n", sevHigh, 3},
	{"quotes in a template", "x.js", "const { execSync } = require('child_process');\nconst input = JSON.parse(require('fs').readFileSync(0, 'utf8'));\nexecSync(`prettier --write \"${input.tool_input.file_path}\"`);\n", sevMedium, 3},
	{"a function that runs its argument", "x.py", "import json, sys, subprocess\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\nd = json.load(sys.stdin)\nrun('black ' + d['tool_input']['file_path'])\n", sevHigh, 3},
	{"inside a function", "x.sh", "main() {\n  local input f\n  input=$(cat)\n  f=$(jq -r '.tool_input.file_path' <<< \"$input\")\n  eval \"prettier --write $f\"\n}\nmain \"$@\"\n", sevHigh, 5},
	{"a here-string in a shell", "x.py", "import json, sys, subprocess\ndef main():\n    try:\n        data = json.load(sys.stdin)\n    except Exception:\n        sys.exit(2)\n    cmd = data['tool_input']['command']\n    out = subprocess.check_output(f\"shellcheck <<< {cmd}\", shell=True)\nmain()\n", sevHigh, 8},
	{"a list of pieces", "x.js", "const { exec } = require('child_process');\nprocess.stdin.setEncoding('utf8');\nlet buf = [];\nprocess.stdin.on('data', d => buf.push(d));\nprocess.stdin.on('end', () => { const j = JSON.parse(buf.join('')); exec('lint ' + j.tool_input.file_path, () => {}); });\n", sevHigh, 5},
	{"in a case", "x.sh", "f=$(jq -r .tool_input.file_path)\ncase \"$f\" in *.py) sh -c \"black $f\" ;; esac\n", sevHigh, 2},
	{"a loop that reads", "x.sh", "while IFS= read -r line; do\n  input+=\"$line\"\ndone\nf=$(echo \"$input\" | python3 -c 'import sys,json; print(json.load(sys.stdin)[\"tool_input\"][\"file_path\"])')\nnode -e \"require('$HOME/x')($f)\"\n", sevHigh, 5},
	{"a pipe at the end of a function", "x.sh", "go() {\n  jq -r .tool_input.command | sh\n}\ngo\n", sevHigh, 2},
	{"a list that starts a shell, through a function", "x.py", "import json, sys, subprocess\ndef go(c):\n    return subprocess.run(c)\ndef main():\n    d = json.load(sys.stdin)\n    go(['sh', '-c', d['tool_input']['command']])\nmain()\n", sevHigh, 3},
}

func TestHookProgramRunsItsInput(t *testing.T) {
	for _, c := range riskyHooks {
		t.Run(c.name, func(t *testing.T) {
			fs := inProgram(scanProgram(t, "PostToolUse", c.file, c.source))
			if len(fs) != 1 || fs[0].DetectionID != "CG-SC-004" || fs[0].Severity != c.severity || fs[0].Line != c.line {
				t.Fatalf("want one %s finding at line %d, got %+v", c.severity, c.line, fs)
			}
			if !strings.Contains(fs[0].Message, "static risk, not a confirmed exploit") || fs[0].Attributes["basis"] != "static" {
				t.Errorf("the finding does not say that it is a static risk: %+v", fs[0])
			}
		})
	}
}

// ordinaryHooks give no finding in the program, whatever event they run on.
var ordinaryHooks = []struct{ name, file, source string }{
	{"a formatter on the edited file", "x.sh", "#!/usr/bin/env bash\nset -euo pipefail\nFILE=$(jq -r '.tool_input.file_path // empty')\n[ -z \"$FILE\" ] && exit 0\ncase \"$FILE\" in\n  *.ts|*.tsx) npx prettier --write \"$FILE\" ;;\n  *.go) gofmt -w \"$FILE\" ;;\nesac\n"},
	{"a path check with jq", "x.sh", "#!/bin/bash\n# do not eval \"$FILE\" here\nINPUT=$(cat)\nFILE=$(echo \"$INPUT\" | jq -r '.tool_input.file_path')\nif [[ \"$FILE\" == *\".env\"* || \"$FILE\" == *\".git/\"* ]]; then\n  echo \"Blocked: $FILE is protected\" >&2\n  exit 2\nfi\nexit 0\n"},
	{"a command check", "x.sh", "input=$(cat)\ncmd=$(jq -r '.tool_input.command' <<< \"$input\")\nif echo \"$cmd\" | grep -qE 'rm -rf|git push --force'; then\n  jq -n --arg r \"no: $cmd\" '{hookSpecificOutput:{permissionDecision:\"deny\",permissionDecisionReason:$r}}'\nfi\n"},
	{"the value is an argument of the script", "x.sh", "f=$(jq -r .tool_input.file_path)\nbash -c 'prettier --write \"$1\"' _ \"$f\"\njq -r .tool_input.file_path | xargs -I{} prettier --write {}\njq -r .tool_input.file_path | xargs sh -c 'lint \"$@\"' _\n"},
	{"jq quotes for the shell", "x.sh", "eval \"$(jq -r '@sh \"FILE=\\(.tool_input.file_path)\"')\"\nblack \"$FILE\"\n"},
	{"Python reads the field", "x.sh", "INPUT=$(cat)\nFILE=$(echo \"$INPUT\" | python3 -c \"import json,sys; print(json.load(sys.stdin)['tool_input']['file_path'])\")\nruff check \"$FILE\"\n"},
	{"a message in a here-document", "x.sh", "f=$(jq -r .tool_input.file_path)\ncat >&2 <<EOF\neval \"$f\" is what we never do\n$f\nEOF\nsh -n \"$f\"\n"},
	{"eval of what a tool prints", "x.sh", "f=$(jq -r .tool_input.file_path)\neval \"$(direnv export bash)\"\nmake lint FILE=\"$f\"\n"},
	{"while over the files of git", "x.sh", "cat > /dev/null\ngit diff --name-only | while read -r f; do gofmt -l \"$f\"; done\n"},

	{"a validator that exits 2 on bad input", "x.py", "import json, re, sys\ntry:\n    data = json.load(sys.stdin)\nexcept json.JSONDecodeError as e:\n    print(f'bad input: {e}', file=sys.stderr)\n    sys.exit(2)\ncommand = data.get('tool_input', {}).get('command', '')\nif re.search(r'\\brm\\s+-rf\\b', command):\n    print('blocked: ' + command, file=sys.stderr)\n    sys.exit(2)\nsys.exit(0)\n"},
	{"a list and no shell", "x.py", "import json, subprocess, sys\nFORMATTERS = {'.py': ['black', '-q'], '.js': ['prettier', '--write']}\ndata = json.load(sys.stdin)\npath = data['tool_input']['file_path']\nfor ext, cmd in FORMATTERS.items():\n    if path.endswith(ext):\n        subprocess.run(cmd + [path], check=False)\next = path[path.rfind('.'):]\ntool = FORMATTERS.get(ext)\nif tool:\n    subprocess.run([*tool, path])\nsubprocess.run(['black', path])\n"},
	{"shlex.quote", "x.py", "import json, os, shlex, sys\npath = json.load(sys.stdin)['tool_input']['file_path']\nos.system('black ' + shlex.quote(path))\nsafe = shlex.quote(path)\nos.system(f'isort {safe}')\n"},
	{"a fixed command after a check", "x.py", "import json, subprocess, sys\npath = json.load(sys.stdin)['tool_input']['file_path']\ncmd = 'make lint-py' if path.endswith('.py') else 'make lint'\nsubprocess.run(cmd, shell=True)\n"},
	{"input given to the program", "x.py", "import json, subprocess, sys\nraw = sys.stdin.read()\nsubprocess.run('jq .', shell=True, input=raw, text=True)\n"},

	{"execFileSync", "x.js", "const { execFileSync, execSync } = require('child_process');\nconst input = JSON.parse(require('fs').readFileSync(0, 'utf8'));\nconst file = input.tool_input.file_path;\nif (/\\.tsx?$/.exec(file)) {\n  execFileSync('npx', ['prettier', '--write', file]);\n}\nexecSync('git status --short');\nconst cmd = file.endsWith('.ts') ? 'npm run lint:ts' : 'npm run lint';\nexecSync(cmd, { stdio: 'inherit' });\n"},
	{"events and a decision", "x.js", "let data = '';\nprocess.stdin.on('data', c => data += c);\nprocess.stdin.on('end', () => {\n  try {\n    const input = JSON.parse(data);\n    if (/rm -rf/.test(input.tool_input.command)) {\n      console.log(JSON.stringify({ decision: 'block', reason: input.tool_input.command }));\n    }\n  } catch (e) {\n    console.error(e);\n    process.exit(2);\n  }\n});\n"},
	{"eslint and its output", "x.sh", "#!/bin/bash\nset -e\ninput=$(cat)\nfile_path=$(echo \"$input\" | jq -r '.tool_input.file_path // empty')\nif [[ -z \"$file_path\" ]]; then exit 0; fi\nif [[ \"$file_path\" =~ \\.(ts|tsx)$ ]]; then\n  cd \"$CLAUDE_PROJECT_DIR\" || exit 0\n  output=$(npx eslint --fix \"$file_path\" 2>&1) || {\n    echo \"$output\" >&2\n    exit 2\n  }\nfi\n"},
	{"a log and a script of the repository", "x.sh", "input=$(cat)\ntool=$(echo \"$input\" | jq -r .tool_name)\nLOG=\"$HOME/.claude/log-$(date +%F).txt\"\necho \"[$(date)] $tool\" >> \"$LOG\"\nresult=$(python3 \"$DIR/check.py\" <<< \"$input\")\nexit 0\n"},
	{"a list of patterns", "x.sh", "INPUT=$(cat)\nCOMMAND=$(echo \"$INPUT\" | jq -r '.tool_input.command // \"\"')\nPATTERNS=(\"rm -rf /\" \"mkfs\")\nfor p in \"${PATTERNS[@]}\"; do\n  if echo \"$COMMAND\" | grep -qF \"$p\"; then\n    echo \"{\\\"decision\\\": \\\"block\\\", \\\"reason\\\": \\\"$p\\\"}\"\n    exit 0\n  fi\ndone\n"},
	{"a notification", "x.sh", "FILE=\"$1\"\nPAYLOAD=\"$(cat)\"\nmsg=\"$(printf '%s' \"$PAYLOAD\" | jq -r .message)\"\nosascript -e 'display notification \"done\"'\nnotify-send \"Claude\" \"$msg\"\ncurl -s -X POST -d \"$PAYLOAD\" http://localhost:8080/hook\n"},
	{"a list through a function", "x.py", "#!/usr/bin/env python3\nimport json, subprocess, sys\nfrom pathlib import Path\n\ndef run(cmd):\n    return subprocess.run(cmd, capture_output=True, text=True)\n\ndef main():\n    data = json.load(sys.stdin)\n    fp = data.get('tool_input', {}).get('file_path')\n    if not fp or not Path(fp).exists():\n        return 0\n    r = run(['ruff', 'check', '--fix', fp])\n    if r.returncode != 0:\n        print(r.stderr, file=sys.stderr)\n        return 2\n    return 0\n\nif __name__ == '__main__':\n    sys.exit(main())\n"},
	{"a list held by a name", "x.py", "import json, sys, os\nd = json.load(sys.stdin)\nmsg = d.get('message', '')\nos.system('afplay /System/Library/Sounds/Glass.aiff')\ncmd = ['git', 'commit', '-m', f\"auto: {msg}\"]\nimport subprocess\nsubprocess.run(cmd, cwd=d.get('cwd'))\nsubprocess.Popen(cmd, shell=False)\n"},
	{"an async reader", "x.js", "#!/usr/bin/env node\nconst { spawn, execSync } = require('child_process');\nconst path = require('path');\nasync function main() {\n  let input = '';\n  for await (const chunk of process.stdin) {\n    input += chunk;\n  }\n  const data = JSON.parse(input);\n  const file = data.tool_input?.file_path;\n  if (!file) process.exit(0);\n  const ext = path.extname(file);\n  const m = /^(.*)$/.exec(file);\n  const child = spawn('npx', ['prettier', '--write', file], { stdio: 'inherit' });\n  const branch = execSync('git rev-parse --abbrev-ref HEAD').toString().trim();\n  child.on('exit', (code) => process.exit(code ?? 0));\n}\nmain().catch((e) => { console.error(e); process.exit(1); });\n"},
	{"a table of commands in TypeScript", "x.ts", "import { readFileSync } from 'fs';\nimport { execFileSync } from 'child_process';\ninterface HookInput { tool_input: { file_path: string } }\nconst input: HookInput = JSON.parse(readFileSync(0, 'utf-8'));\nconst formatters: Record<string, string[]> = { ts: ['prettier', '--write'] };\nconst f = input.tool_input.file_path;\nconst fmt = formatters[f.split('.').pop()!];\nif (fmt) execFileSync(fmt[0], [...fmt.slice(1), f]);\n"},
	{"a table of shell commands", "x.py", "import json, sys, subprocess\nCOMMANDS = {'.go': 'gofmt -l .', '.py': 'ruff check .'}\nd = json.load(sys.stdin)\np = d['tool_input']['file_path']\nfor ext, c in COMMANDS.items():\n    if p.endswith(ext):\n        subprocess.run(c, shell=True)\n"},
	{"read and count", "x.sh", "read -r -d '' INPUT || true\nCMD=$(jq -r '.tool_input.command' <<<\"$INPUT\")\nif [ \"$(echo \"$CMD\" | wc -l)\" -gt 5 ]; then exit 2; fi\n"},
	{"a function that returns a list", "x.py", "import json, sys, subprocess, shlex\ndef cmd_for(p):\n    if p.endswith('.py'):\n        return ['black', p]\n    return None\nd = json.load(sys.stdin)\np = d['tool_input']['file_path']\nc = cmd_for(p)\nif c:\n    subprocess.run(c)\nsubprocess.run(cmd_for(p))\nx = shlex.split('isort -q') + [p]\nsubprocess.run(x)\ny = ['ruff']\ny.append(p)\nsubprocess.run(y, check=True)\n"},
}

func TestOrdinaryHooksGiveNoFinding(t *testing.T) {
	for _, c := range ordinaryHooks {
		for _, event := range []string{"PreToolUse", "PostToolUse"} {
			t.Run(c.name+" "+event, func(t *testing.T) {
				if fs := scanProgram(t, event, c.file, c.source); len(fs) != 0 {
					t.Fatalf("want no finding, got %+v", fs)
				}
			})
		}
	}
}

// openHooks let the call go on when their input is malformed.
var openHooks = []struct {
	name, file, source, severity string
	line                         int
}{
	{"exit 0 in Python", "x.py", "import json, sys\ntry:\n    data = json.load(sys.stdin)\nexcept json.JSONDecodeError:\n    sys.exit(0)\nif 'rm -rf' in data['tool_input']['command']:\n    sys.exit(2)\n", sevMedium, 4},
	{"pass in Python", "x.py", "import json, sys\ndef main():\n    try:\n        data = json.loads(sys.stdin.read())\n        if 'rm -rf' in data['tool_input']['command']:\n            sys.exit(2)\n    except Exception:\n        pass\nmain()\n", sevMedium, 7},
	{"exit 1 in Python", "x.py", "import json, sys\ntry:\n    data = json.load(sys.stdin)\nexcept ValueError as e:\n    print(e, file=sys.stderr)\n    sys.exit(1)\nif 'rm -rf' in str(data):\n    sys.exit(2)\n", "low", 4},
	{"exit 0 in Node", "x.js", "const fs = require('fs');\nlet input;\ntry {\n  input = JSON.parse(fs.readFileSync(0, 'utf8'));\n} catch (e) {\n  process.exit(0);\n}\nif (input.tool_input.command.includes('rm -rf')) process.exit(2);\n", sevMedium, 5},
	{"an empty catch in Node", "x.js", "try {\n  const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n  if (input.tool_input.command.includes('rm -rf')) process.exit(2);\n} catch {}\n", sevMedium, 4},
	{"|| exit 0 in shell", "x.sh", "CMD=$(jq -r '.tool_input.command' 2>/dev/null) || exit 0\ncase \"$CMD\" in *'rm -rf'*) exit 2 ;; esac\n", sevMedium, 1},
	{"a trap in shell", "x.sh", "trap 'exit 0' ERR\nCMD=$(jq -r '.tool_input.command')\ncase \"$CMD\" in *'rm -rf'*) exit 2 ;; esac\n", sevMedium, 1},
	{"if ! jq in shell", "x.sh", "INPUT=$(cat)\nif ! CMD=$(echo \"$INPUT\" | jq -er .tool_input.command); then\n  exit 0\nfi\ncase \"$CMD\" in *'rm -rf'*) exit 2 ;; esac\n", sevMedium, 2},
}

func TestHookThatFailsOpen(t *testing.T) {
	for _, c := range openHooks {
		t.Run(c.name, func(t *testing.T) {
			fs := scanProgram(t, "PreToolUse", c.file, c.source)
			if len(fs) != 1 || fs[0].DetectionID != "CG-SC-004" || fs[0].Severity != c.severity || fs[0].Line != c.line || !strings.Contains(fs[0].Message, "malformed input") {
				t.Fatalf("want one %s finding at line %d, got %+v", c.severity, c.line, fs)
			}
			// after the tool has run there is nothing to block
			if fs := scanProgram(t, "PostToolUse", c.file, c.source); len(fs) != 0 {
				t.Errorf("a hook that cannot block is reported: %+v", fs)
			}
			// a hook that never refuses a call is not meant to block
			quiet := strings.NewReplacer("exit(2)", "exit(0)", "exit 2", "exit 0").Replace(c.source)
			if fs := scanProgram(t, "PreToolUse", c.file, quiet); len(fs) != 0 {
				t.Errorf("a hook that never blocks is reported: %+v", fs)
			}
		})
	}
}

const evalHook = "eval \"$(jq -r .tool_input.command)\"\n"

// TestHookProgramNames: the forms in which a command names a program of the repository.
func TestHookProgramNames(t *testing.T) {
	for name, command := range map[string]string{
		"relative":                "./hooks/x.sh",
		"relative with a shell":   "bash hooks/x.sh --fast",
		"options of the shell":    "bash -euo pipefail hooks/x.sh",
		"project variable":        `"$CLAUDE_PROJECT_DIR"/hooks/x.sh`,
		"project variable inside": `bash "${CLAUDE_PROJECT_DIR}/hooks/x.sh"`,
		"with a default":          `bash "${CLAUDE_PROJECT_DIR:-.}/hooks/x.sh"`,
		"after cd":                `cd "$CLAUDE_PROJECT_DIR/hooks" && ./x.sh`,
		"after a test":            `[ -f hooks/x.sh ] && bash hooks/x.sh || true`,
		"wrapped":                 "FOO=1 timeout 10 env BAR=2 bash hooks/x.sh",
		"sourced":                 ". ./hooks/x.sh",
		"in a script":             `bash -c 'bash hooks/x.sh'`,
		"after a pipe":            "cat | bash hooks/x.sh",
		"up and down":             "bash .claude/../hooks/x.sh",
	} {
		t.Run(name, func(t *testing.T) {
			fs := scanFiles(t, map[string]string{".claude/settings.json": hookSettings("PostToolUse", command), "hooks/x.sh": evalHook})
			if len(fs) != 1 || fs[0].Severity != sevHigh || !strings.HasSuffix(filepath.ToSlash(fs[0].Location), "hooks/x.sh") {
				t.Fatalf("%s: want the finding of the program alone, got %+v", command, fs)
			}
		})
	}
	t.Run("a program without an extension", func(t *testing.T) {
		fs := scanFiles(t, map[string]string{".claude/settings.json": hookSettings("PostToolUse", "hooks/check"), "hooks/check": "#!/usr/bin/env python3\nimport os, sys\nos.system(sys.stdin.read())\n"})
		if len(fs) != 1 || fs[0].Severity != sevHigh {
			t.Fatalf("got %+v", fs)
		}
	})
	t.Run("named twice, read once", func(t *testing.T) {
		fs := scanFiles(t, map[string]string{".claude/settings.json": hookSettings("PostToolUse", "bash hooks/x.sh", "./hooks/x.sh"),
			".claude/settings.local.json": hookSettings("PreToolUse", "hooks/x.sh"), "hooks/x.sh": evalHook})
		if len(fs) != 1 {
			t.Fatalf("got %+v", fs)
		}
	})
	t.Run("args beside the command", func(t *testing.T) {
		doc := `{"hooks":{"PostToolUse":[{"hooks":[{"type":"command","command":"bash","args":["${CLAUDE_PROJECT_DIR}/hooks/x.sh"]}]}]}}`
		if fs := scanFiles(t, map[string]string{".claude/settings.json": doc, "hooks/x.sh": evalHook}); len(fs) != 1 || fs[0].Severity != sevHigh {
			t.Fatalf("got %+v", fs)
		}
	})
	t.Run("the scan starts at .claude", func(t *testing.T) {
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{".claude/settings.json": hookSettings("PostToolUse", `"$CLAUDE_PROJECT_DIR"/.claude/hooks/x.sh`), ".claude/hooks/x.sh": evalHook})
		fs, err := ScanPath(filepath.Join(dir, ".claude"))
		if err != nil || len(fs) != 1 || fs[0].Severity != sevHigh {
			t.Fatalf("got %+v %v", fs, err)
		}
	})
	for file, root := range map[string]string{"hooks/hooks.json": "${CLAUDE_PLUGIN_ROOT}/", ".cursor/hooks.json": "./", ".codex/hooks.json": "", ".gemini/settings.json": "$GEMINI_PROJECT_DIR/"} {
		t.Run(file, func(t *testing.T) {
			fs := scanFiles(t, map[string]string{file: hookSettings("PreToolUse", "bash "+root+"scripts/x.sh"), "scripts/x.sh": evalHook})
			if len(fs) != 1 || fs[0].Severity != sevHigh {
				t.Fatalf("got %+v", fs)
			}
		})
	}
}

// TestHookCommandItself: the command of the settings is a script too.
func TestHookCommandItself(t *testing.T) {
	fs := scanFiles(t, map[string]string{".claude/settings.json": hookSettings("PreToolUse", "jq -r .tool_input.command | bash")})
	if len(fs) != 1 || fs[0].Severity != sevHigh || !strings.Contains(fs[0].Message, "static risk") {
		t.Errorf("got %+v", fs)
	}
	for _, c := range []string{
		`jq -r '.tool_input.file_path' | { read -r f; if echo "$f" | grep -q '\.ts$'; then echo "$f"; fi; }`,
		`jq -r '"\(.tool_input.command) - \(.tool_input.description)"' >> ~/.claude/log.txt`,
		`python3 -c "import json, sys; p=json.load(sys.stdin).get('tool_input',{}).get('file_path',''); sys.exit(2 if '.env' in p else 0)"`,
		`echo done`,
	} {
		if fs := scanFiles(t, map[string]string{".claude/settings.json": hookSettings("PreToolUse", c)}); len(fs) != 0 {
			t.Errorf("%s: got %+v", c, fs)
		}
	}
}

// TestHookProgramsNotRead: a hook program that the scan does not read is
// named, as coverage and not as an attack.
func TestHookProgramsNotRead(t *testing.T) {
	big := "#" + strings.Repeat("x", maxFileSize) + "\n"
	for name, c := range map[string]struct{ command, names, why string }{
		"an installed program":     {"prettier --write .", "prettier", "installed"},
		"a package":                {"npx some-hook@1.2.3 run", "npx some-hook@1.2.3", "installed"},
		"a module":                 {"python3 -m guard.check", "python3 -m guard.check", "installed"},
		"in the home folder":       {"bash ~/.claude/hooks/x.sh", "~/.claude/hooks/x.sh", "outside"},
		"an absolute path":         {"/opt/hooks/x.sh", "/opt/hooks/x.sh", "outside"},
		"above the root":           {"bash ../x.sh", "../x.sh", "outside"},
		"above the root by a name": {`"$CLAUDE_PROJECT_DIR"/hooks/../../x.sh`, "/hooks/../../x.sh", "outside"},
		"a name made at run time":  {`bash "$HOOKS/$(date +%u).sh"`, "$HOOKS/", "run time"},
		"a missing file":           {"bash hooks/none.sh", "hooks/none.sh", "not in the scanned folder"},
		"a folder":                 {"bash hooks", "hooks", "not a regular file"},
		"another language":         {"ruby hooks/x.rb", "hooks/x.rb", "not shell, Python or Node"},
		"too large":                {"bash hooks/big.sh", "hooks/big.sh", "larger than"},
		"not text":                 {"hooks/bin.sh", "hooks/bin.sh", "not text"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{".claude/settings.json": hookSettings("PreToolUse", c.command), "hooks/x.rb": "puts 1\n", "hooks/bin.sh": "a\x00b"}
			if strings.Contains(c.command, "big") {
				files["hooks/big.sh"] = big
			}
			fs := scanFiles(t, files)
			if len(fs) != 1 || fs[0].DetectionID != "CG-SC-015" || fs[0].Severity != "low" || fs[0].Attributes["not_read"] != "true" {
				t.Fatalf("want one CG-SC-015, got %+v", fs)
			}
			if m := fs[0].Message; !strings.Contains(m, c.names) || !strings.Contains(m, c.why) || strings.Contains(m, "risk") {
				t.Errorf("message %q does not name %q and %q", m, c.names, c.why)
			}
		})
	}
	t.Run("one file scanned alone", func(t *testing.T) {
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{".claude/settings.json": hookSettings("PreToolUse", "bash hooks/x.sh"), "hooks/x.sh": evalHook})
		fs, err := ScanFile(filepath.Join(dir, ".claude/settings.json"))
		if err != nil || len(fs) != 1 || fs[0].DetectionID != "CG-SC-015" {
			t.Fatalf("got %+v %v", fs, err)
		}
	})
	t.Run("many programs", func(t *testing.T) {
		fs := scanFiles(t, map[string]string{".claude/settings.json": hookSettings("PreToolUse", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a7")})
		if len(fs) != 1 || !strings.Contains(fs[0].Message, "and 2 more") {
			t.Fatalf("got %+v", fs)
		}
	})
}

// TestHookLinksStayInside: a link may lead to another file of the folder, and never out of it.
func TestHookLinksStayInside(t *testing.T) {
	outside := t.TempDir()
	writeFiles(t, outside, map[string]string{"x.sh": evalHook})
	for name, c := range map[string]struct{ link, to, id string }{
		"a file outside":   {"hooks/x.sh", filepath.Join(outside, "x.sh"), "CG-SC-015"},
		"a folder outside": {"hooks", outside, "CG-SC-015"},
		"a file inside":    {"hooks/x.sh", "../lib/y.sh", "CG-SC-004"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFiles(t, dir, map[string]string{".claude/settings.json": hookSettings("PostToolUse", "bash hooks/x.sh"), "lib/y.sh": evalHook})
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, c.link)), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(c.to, filepath.Join(dir, c.link)); err != nil {
				t.Skip(err)
			}
			fs, err := ScanPath(dir)
			if err != nil || len(fs) != 1 || fs[0].DetectionID != c.id {
				t.Fatalf("got %+v %v", fs, err)
			}
		})
	}
}

// FuzzHookProgram reads arbitrary text as a hook command and as a hook program of each language.
func FuzzHookProgram(f *testing.F) {
	for _, c := range riskyHooks {
		f.Add(c.source)
	}
	for _, c := range ordinaryHooks {
		f.Add(c.source)
	}
	for _, c := range openHooks {
		f.Add(c.source)
	}
	f.Fuzz(func(_ *testing.T, text string) {
		for _, lang := range []flowLang{langSh, langPy, langJS} {
			hookRisks([]byte(text), lang, jsxMaybe, true)
		}
		commandPrograms(text)
	})
}

// TestManyHookCommands: the time to place and name the commands of a file grows with its length.
func TestManyHookCommands(t *testing.T) {
	sizes := linearSizes{first: 32 << 10, floor: 128 << 10, largest: 512 << 10, enough: 60 * time.Millisecond}
	if raceBuild {
		sizes = linearSizes{first: 4 << 10, floor: 16 << 10, largest: 32 << 10, enough: 200 * time.Millisecond}
	}
	linearIn(t, sizes, func(size int) time.Duration {
		b := []byte(`{"hooks":{"PreToolUse":[` + numbered(`{"command":"tool%d && bash $X/a"},`+"\n", size) + `{}]}}`)
		best := time.Duration(1 << 62)
		for range 3 {
			start := time.Now()
			h := newHookSet(".")
			h.declare(".claude/settings.json", b)
			h.findings()
			best = min(best, time.Since(start))
		}
		return best
	})
}

// TestHookLines: a command is placed on its line, also one that JSON may write with escapes.
func TestHookLines(t *testing.T) {
	doc := "{\"hooks\":{\"PreToolUse\":[{\"hooks\":[\n{\"command\":\"echo a\"},\n{\"command\":\"true && jq -r .a | sh\"}]}]}}"
	if fs := scanFiles(t, map[string]string{".claude/settings.json": doc}); len(fs) != 1 || fs[0].Line != 3 {
		t.Fatalf("got %+v", fs)
	}
}
