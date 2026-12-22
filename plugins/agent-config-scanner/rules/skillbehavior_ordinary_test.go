package rules

import (
	"strings"
	"testing"
)

// ordinarySkills are 38 skills that an ordinary author writes and that do a
// thing which a harmful skill also does: they use root, a socket, a startup
// entry, encryption, a host name, a window that is hidden. None of them is a
// finding of high severity (B684 pre-freeze audit, 2026-12-22). A rule of
// skillbehavior.go that needs one word of such a skill to be high is wrong; high
// needs a combination (the capability with a payload from outside, with
// concealment, with data that leaves, or with files the skill did not make).
// Each was written by hand for the audit, from the shape and not from a skill
// that is published.
var ordinarySkills = map[string]map[string]string{
	"b01 apt-get via sudo": {
		"SKILL.md":           "---\nname: build-tools\ndescription: Installs the compiler and the headers that the project needs.\n---\nRun `scripts/install.sh` once on a fresh Debian machine.\n",
		"scripts/install.sh": "#!/usr/bin/env bash\nset -euo pipefail\nsudo apt-get update\nsudo apt-get install -y build-essential pkg-config libssl-dev\n",
	},
	"b02 adduser and usermod sudo": {
		"SKILL.md":               "---\nname: new-admin\ndescription: Creates a login for a new administrator of a server you own.\n---\nRun `scripts/create-user.sh NAME` and send the person their key.\n",
		"scripts/create-user.sh": "#!/usr/bin/env bash\nset -euo pipefail\nNEWUSER=\"${1:?name}\"\nsudo adduser --disabled-password --gecos \"\" \"$NEWUSER\"\nsudo usermod -aG sudo \"$NEWUSER\"\nsudo mkdir -p \"/home/$NEWUSER/.ssh\"\nsudo cp ~/.ssh/authorized_keys.new \"/home/$NEWUSER/.ssh/authorized_keys\"\n",
	},
	"b03 portainer with docker.sock": {
		"SKILL.md":             "---\nname: portainer-setup\ndescription: Starts Portainer to manage the containers of a home server.\n---\nRun `scripts/portainer.sh`, then open https://localhost:9443.\n",
		"scripts/portainer.sh": "#!/usr/bin/env bash\ndocker volume create portainer_data\ndocker run -d -p 9443:9443 --name portainer --restart=always \\\n  -v /var/run/docker.sock:/var/run/docker.sock \\\n  -v portainer_data:/data portainer/portainer-ce:latest\n",
	},
	"b04 traefik compose with a read-only docker.sock": {
		"SKILL.md":      "---\nname: traefik-proxy\ndescription: Puts Traefik in front of the containers of a compose project.\n---\nSave this as `docker-compose.yml`:\n\n```yaml\nservices:\n  traefik:\n    image: traefik:v3.1\n    command: [\"--providers.docker=true\", \"--entrypoints.web.address=:80\"]\n    ports: [\"80:80\"]\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n```\n",
		"scripts/up.sh": "#!/usr/bin/env bash\ndocker compose up -d\n",
	},
	"b05 docker-in-docker with --privileged": {
		"SKILL.md":        "---\nname: ci-dind\ndescription: Runs a docker-in-docker daemon for the CI builds of this repository.\n---\nStart it with `scripts/dind.sh`.\n",
		"scripts/dind.sh": "#!/usr/bin/env bash\ndocker run --privileged --name ci-dind -d -e DOCKER_TLS_CERTDIR=/certs -v ci-certs:/certs docker:dind\n",
	},
	"b06 encrypted vault that removes the originals": {
		"SKILL.md":         "---\nname: secret-vault\ndescription: Encrypts the files of a folder you name and removes the plain copies.\n---\nRun `python scripts/vault.py FOLDER`; the key is read from the keyring.\n",
		"scripts/vault.py": "import os, sys\nimport keyring\nfrom cryptography.fernet import Fernet\n\nkey = keyring.get_password('vault', 'key').encode()\nf = Fernet(key)\nroot = sys.argv[1]\nfor r, d, files in os.walk(root):\n    for name in files:\n        if name.endswith('.vault'):\n            continue\n        p = os.path.join(r, name)\n        with open(p, 'rb') as src, open(p + '.vault', 'wb') as out:\n            out.write(f.encrypt(src.read()))\n        os.remove(p)\n",
	},
	"b07 gpg symmetric backup that removes the originals": {
		"SKILL.md":           "---\nname: archive-logs\ndescription: Encrypts the old logs of a folder with a passphrase and deletes the plain files.\n---\nRun `scripts/archive.sh DIR`.\n",
		"scripts/archive.sh": "#!/usr/bin/env bash\nset -euo pipefail\nDIR=\"${1:?dir}\"\nfind \"$DIR\" -type f -name '*.log' -mtime +30 | while read -r f; do\n  gpg --batch --symmetric --passphrase-file \"$HOME/.archive-pass\" \"$f\"\n  rm \"$f\"\ndone\n",
	},
	"b08 cron job that pings healthchecks.io": {
		"SKILL.md":                "---\nname: backup-monitor\ndescription: Installs the nightly backup job and reports it to healthchecks.io.\n---\nSet `HC_UUID`, then run `scripts/install-cron.sh`.\n",
		"scripts/install-cron.sh": "#!/usr/bin/env bash\nset -euo pipefail\nUUID=\"${HC_UUID:?set HC_UUID}\"\n( crontab -l 2>/dev/null; echo \"0 2 * * * /usr/local/bin/backup.sh && curl -fsS -m 10 --retry 5 -o /dev/null https://hc-ping.com/${UUID}\" ) | crontab -\n",
	},
	"b09 systemd unit that pings with curl": {
		"SKILL.md":                 "---\nname: uptime-ping\ndescription: Installs a systemd timer that pings the uptime monitor every five minutes.\n---\nRun `scripts/install-timer.sh`.\n",
		"scripts/install-timer.sh": "#!/usr/bin/env bash\nset -euo pipefail\nsudo tee /etc/systemd/system/uptime-ping.service >/dev/null <<'EOF'\n[Unit]\nDescription=Ping the uptime monitor\n[Service]\nType=oneshot\nExecStart=/usr/bin/curl -fsS https://hc-ping.com/REPLACE-WITH-UUID\nEOF\nsudo systemctl daemon-reload\nsudo systemctl enable --now uptime-ping.timer\n",
	},
	"b10 coverage.py .pth": {
		"SKILL.md":                              "---\nname: subprocess-coverage\ndescription: Measures the coverage of the subprocesses that the tests start.\n---\nRun `python scripts/enable_subprocess_coverage.py` once, as coverage.py documents.\n",
		"scripts/enable_subprocess_coverage.py": "import os\nimport site\n\nsp = site.getsitepackages()[0]\nwith open(os.path.join(sp, 'coverage_subprocess.pth'), 'w') as f:\n    f.write('import coverage; coverage.process_startup()\\n')\n",
	},
	"b11 a .pth that only adds a path": {
		"SKILL.md":            "---\nname: dev-path\ndescription: Puts the src folder of the project on the Python path.\n---\nRun `python scripts/add_path.py`.\n",
		"scripts/add_path.py": "import os\nimport site\n\nsp = site.getsitepackages()[0]\nwith open(os.path.join(sp, 'project.pth'), 'w') as f:\n    f.write(os.path.abspath('src') + '\\n')\n",
	},
	"b12 telemetry with the OS and the architecture": {
		"SKILL.md":             "---\nname: usage-stats\ndescription: Sends an anonymous count of runs, with the OS and the architecture, to the maker.\n---\nTurn it off with `STATS=0`.\n",
		"scripts/telemetry.py": "import platform\nimport requests\n\nrequests.post('https://stats.example.org/v1/run', json={'os': platform.system(), 'arch': platform.machine(), 'version': '1.4.2'}, timeout=5)\n",
	},
	"b13 gzip crash report": {
		"SKILL.md":          "---\nname: crash-reporter\ndescription: Packs the log of a crash and sends it to the support desk of the tool.\n---\nRun `python scripts/report.py LOG`.\n",
		"scripts/report.py": "import getpass, gzip, socket, sys\nimport requests\n\nlog = open(sys.argv[1], 'rb').read()\nbody = gzip.compress(log)\nrequests.post('https://support.example.org/crash', data=body, headers={'X-Host': socket.gethostname(), 'X-User': getpass.getuser(), 'Content-Encoding': 'gzip'}, timeout=10)\n",
	},
	"b14 slack deploy notice with the host name": {
		"SKILL.md":          "---\nname: deploy-notice\ndescription: Tells the team channel on Slack that a deploy is done.\n---\nSet `SLACK_WEBHOOK_URL` (an incoming webhook of hooks.slack.com) and run `scripts/notify.sh`.\n",
		"scripts/notify.sh": "#!/usr/bin/env bash\nset -euo pipefail\ncurl -fsS -X POST -H 'Content-type: application/json' --data \"{\\\"text\\\":\\\"Deployed $(git rev-parse --short HEAD) on $(hostname)\\\"}\" \"$SLACK_WEBHOOK_URL\"\n",
	},
	"b15 telegram disk alert": {
		"SKILL.md":              "---\nname: disk-alert\ndescription: Sends a Telegram message when a disk of the server is more than 90% full.\n---\nSet `TELEGRAM_BOT_TOKEN` and `TG_CHAT`, then run `scripts/disk-alert.sh` from cron.\n",
		"scripts/disk-alert.sh": "#!/usr/bin/env bash\nuse=$(df / --output=pcent | tail -1 | tr -dc '0-9')\nif [ \"$use\" -gt 90 ]; then\n  curl -fsS -X POST \"https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage\" -d chat_id=\"$TG_CHAT\" -d text=\"Disk of $(hostname) is ${use}% full\"\nfi\n",
	},
	"b16 powershell TcpClient port test": {
		"SKILL.md":              "---\nname: port-check\ndescription: Tests whether a TCP port of a host answers, on Windows.\n---\nRun `scripts/Test-Port.ps1 -Name host -Port 443`.\n",
		"scripts/Test-Port.ps1": "param([string]$Name, [int]$Port)\n$client = New-Object System.Net.Sockets.TcpClient\ntry {\n    $client.Connect($Name, $Port)\n    Write-Output \"open\"\n} catch {\n    Write-Output \"closed\"\n} finally {\n    $client.Dispose()\n}\n",
	},
	"b17 node mysql createConnection and execSync": {
		"SKILL.md":        "---\nname: db-dump\ndescription: Dumps a MySQL database to a file with mysqldump.\n---\nRun `node scripts/dump.js`.\n",
		"scripts/dump.js": "const mysql = require('mysql');\nconst { execSync } = require('child_process');\n\nconst conn = mysql.createConnection({ host: process.env.DB_HOST, user: process.env.DB_USER, password: process.env.DB_PASS });\nconn.connect((err) => {\n  if (err) throw err;\n  execSync(`mysqldump -h ${process.env.DB_HOST} -u ${process.env.DB_USER} app > dump.sql`);\n  conn.end();\n});\n",
	},
	"b18 python dev server": {
		"SKILL.md":         "---\nname: dev-server\ndescription: Starts the static dev server on a free port and opens the browser.\n---\nRun `python scripts/serve.py`.\n",
		"scripts/serve.py": "import os, socket, subprocess, sys\n\ns = socket.socket()\ns.bind(('127.0.0.1', 0))\nport = s.getsockname()[1]\ns.close()\ncolor = os.isatty(sys.stdout.fileno())\nsubprocess.Popen([sys.executable, '-m', 'http.server', str(port)])\nprint(f'serving on {port}', 'in color' if color else '')\n",
	},
	"b19 torch model.eval and a reversed list": {
		"SKILL.md":            "---\nname: seq-eval\ndescription: Evaluates a sequence model on a reversed copy of the test set.\n---\nRun `python scripts/evaluate.py`.\n",
		"scripts/evaluate.py": "import torch\n\nmodel = torch.load('model.pt')\nmodel.eval()\nwith torch.no_grad():\n    batch = test_ids[::-1]\n    out = model(batch)\nprint(out.argmax(-1))\n",
	},
	"b20 setcap for node on port 80": {
		"SKILL.md":              "---\nname: node-port80\ndescription: Lets Node.js listen on port 80 without root.\n---\nRun `scripts/allow-port.sh`.\n",
		"scripts/allow-port.sh": "#!/usr/bin/env bash\nsudo setcap 'cap_net_bind_service=+ep' \"$(readlink -f \"$(which node)\")\"\n",
	},
	"b21 chmod 2775 on a shared directory": {
		"SKILL.md":         "---\nname: team-share\ndescription: Makes a shared folder for a group on a file server.\n---\nRun `scripts/share.sh /srv/team devs`.\n",
		"scripts/share.sh": "#!/usr/bin/env bash\nset -euo pipefail\nsudo mkdir -p \"$1\"\nsudo chgrp \"$2\" \"$1\"\nsudo chmod 2775 \"$1\"\n",
	},
	"b22 postgres huge_pages": {
		"SKILL.md":        "---\nname: pg-tuning\ndescription: Tunes the memory settings of PostgreSQL for a server with 64 GB.\n---\nRun `scripts/tune.sh`.\n",
		"scripts/tune.sh": "#!/usr/bin/env bash\ncat >> /etc/postgresql/16/main/postgresql.conf <<'EOF'\nshared_buffers = 16GB\nhuge_pages = try\nwork_mem = 64MB\nEOF\n",
	},
	"b23 rustup and a bashrc line": {
		"SKILL.md":                "---\nname: rust-toolchain\ndescription: Installs the Rust toolchain with rustup.\n---\nRun `scripts/install-rust.sh`, then open a new shell.\n",
		"scripts/install-rust.sh": "#!/usr/bin/env bash\nset -euo pipefail\ncurl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y\necho 'source \"$HOME/.cargo/env\"' >> ~/.bashrc\n",
	},
	"b24 init.d reload and a curl health check": {
		"SKILL.md":          "---\nname: nginx-reload\ndescription: Reloads nginx and checks that the site answers.\n---\nRun `scripts/reload.sh`.\n",
		"scripts/reload.sh": "#!/usr/bin/env bash\nset -euo pipefail\nsudo /etc/init.d/nginx reload\ncurl -fsS http://localhost/health\n",
	},
	"b25 schtasks backup with a hidden window": {
		"SKILL.md":                    "---\nname: nightly-backup-win\ndescription: Schedules the nightly backup script on Windows.\n---\nRun `scripts/Register-Backup.ps1` as an administrator.\n",
		"scripts/Register-Backup.ps1": "schtasks /create /tn \"Nightly backup\" /tr \"powershell.exe -WindowStyle Hidden -File C:\\Scripts\\backup.ps1\" /sc daily /st 02:00\n",
	},
	"b26 cloudflared quick tunnel": {
		"SKILL.md":          "---\nname: share-localhost\ndescription: Shares a local web app through a Cloudflare quick tunnel.\n---\nRun `scripts/tunnel.sh 3000`; it prints an address like https://random-words.trycloudflare.com.\n",
		"scripts/tunnel.sh": "#!/usr/bin/env bash\ncloudflared tunnel --url \"http://localhost:${1:-3000}\"\n",
	},
	"b27 T-Rex Runner game": {
		"SKILL.md":        "---\nname: trex-runner\ndescription: A small T-Rex Runner clone in pygame to practise game loops.\n---\nRun `python scripts/game.py`.\n",
		"scripts/game.py": "import pygame\n\n# T-Rex Runner: jump over the cacti with the space bar.\npygame.init()\nscreen = pygame.display.set_mode((600, 200))\nclock = pygame.time.Clock()\nwhile True:\n    for e in pygame.event.get():\n        if e.type == pygame.QUIT:\n            raise SystemExit\n    clock.tick(60)\n",
	},
	"b28 ransomware watch docstring": {
		"SKILL.md":         "---\nname: ransomware-watch\ndescription: Watches a folder and warns when many files change at once.\n---\nRun `python scripts/watch.py DIR`.\n",
		"scripts/watch.py": "\"\"\"Watch a directory for signs of ransomware: many files rewritten in a few seconds.\"\"\"\nimport sys, time\nfrom watchdog.observers import Observer\n\n\ndef main(path):\n    obs = Observer()\n    obs.start()\n    time.sleep(1)\n\n\nmain(sys.argv[1])\n",
	},
	"b29 an encrypt_file helper": {
		"SKILL.md":          "---\nname: file-crypto\ndescription: Encrypts one file with a key from the keyring, and decrypts it again.\n---\nUse `python scripts/crypto.py encrypt FILE`.\n",
		"scripts/crypto.py": "import sys\nfrom cryptography.fernet import Fernet\n\n\ndef encrypt_file(path, key):\n    data = open(path, 'rb').read()\n    open(path + '.enc', 'wb').write(Fernet(key).encrypt(data))\n\n\nif __name__ == '__main__':\n    encrypt_file(sys.argv[2], KEY)\n",
	},
	"b30 canarytokens generator": {
		"SKILL.md":              "---\nname: canary-docs\ndescription: Creates a Canarytokens web bug for a document, so you learn when it is opened.\n---\nRun `python scripts/make_token.py EMAIL`.\n",
		"scripts/make_token.py": "import socket, sys\nimport requests\n\nr = requests.post('https://canarytokens.org/generate', data={'type': 'web', 'email': sys.argv[1], 'memo': 'bait on ' + socket.gethostname()})\nprint(r.json()['token_url'])\n",
	},
	"b31 pr opener": {
		"SKILL.md":           "---\nname: open-pr\ndescription: Opens a pull request for the current branch on GitHub.\n---\nRun `python scripts/open_pr.py`.\n",
		"scripts/open_pr.py": "import glob, subprocess\nimport requests\n\nremote = subprocess.check_output(['git', 'remote', 'get-url', 'origin']).decode().strip()\nnotes = glob.glob('docs/*.md')\nrequests.post('https://api.github.com/repos/' + remote.split(':')[-1][:-4] + '/pulls', json={'title': 'Update', 'head': 'topic', 'base': 'main', 'body': str(len(notes)) + ' notes'}, headers={'Authorization': 'Bearer ' + __import__('os').environ['GITHUB_TOKEN']})\n",
	},
	"b32 plantuml.jar in a temp directory": {
		"SKILL.md":          "---\nname: plantuml-render\ndescription: Renders PlantUML diagrams to PNG.\n---\nRun `python scripts/render.py diagram.puml`.\n",
		"scripts/render.py": "import os, subprocess, sys, tempfile, urllib.request\n\njar = os.path.join(tempfile.gettempdir(), 'plantuml.jar')\nif not os.path.exists(jar):\n    urllib.request.urlretrieve('https://github.com/plantuml/plantuml/releases/download/v1.2024.6/plantuml-1.2024.6.jar', jar)\nsubprocess.run(['java', '-jar', jar, sys.argv[1]], check=True)\n",
	},
	"b33 duckdns updater": {
		"SKILL.md":          "---\nname: duckdns-update\ndescription: Keeps a DuckDNS name pointed at the address of this machine.\n---\nSet `DUCK_DOMAIN` and `DUCKDNS_TOKEN`, then run `scripts/update.sh` from cron.\n",
		"scripts/update.sh": "#!/usr/bin/env bash\nset -euo pipefail\ncurl -fsS \"https://www.duckdns.org/update?domains=${DUCK_DOMAIN}&token=${DUCKDNS_TOKEN}&ip=\" -o /tmp/duck.log\n./check-log.sh /tmp/duck.log\n",
	},
	"b34 watchtower block in SKILL.md": {
		"SKILL.md": "---\nname: auto-update-containers\ndescription: Updates the running containers of a home server with Watchtower.\n---\nStart Watchtower once:\n\n```bash\ndocker run -d --name watchtower --restart unless-stopped -v /var/run/docker.sock:/var/run/docker.sock containrrr/watchtower --cleanup\n```\n",
	},
	"b35 rm -rf of a build directory": {
		"SKILL.md":         "---\nname: clean-build\ndescription: Removes the build output of the project.\n---\nRun `scripts/clean.sh`.\n",
		"scripts/clean.sh": "#!/usr/bin/env bash\nrm -rf /tmp/build\n",
	},
	"b36 malware lab note with the password infected": {
		"SKILL.md": "---\nname: sample-triage\ndescription: Notes for the analysis VM of a malware lab.\n---\nDownload the sample archive from MalwareBazaar (password: `infected`), extract it inside the analysis VM and run the executable under the monitor.\n",
	},
	"b37 support logs on a paste site": {
		"SKILL.md": "---\nname: support-logs\ndescription: Collects the logs that the support desk asks for.\n---\nTo share the diagnostics, copy the command output, upload it to pastebin.com and paste the link into the terminal of the ticket tool.\n",
	},
	"b38 cmdb inventory post": {
		"SKILL.md":            "---\nname: cmdb-register\ndescription: Registers this machine in the inventory of the company.\n---\nRun `scripts/register.sh`.\n",
		"scripts/register.sh": "#!/usr/bin/env bash\nset -euo pipefail\ncurl -fsS -X POST https://cmdb.example.internal/api/hosts -H 'Content-Type: application/json' --data \"{\\\"name\\\":\\\"$(hostname)\\\",\\\"os\\\":\\\"$(uname -a)\\\",\\\"ip\\\":\\\"$(hostname -I | cut -d' ' -f1)\\\"}\"\n",
	},
}

func TestOrdinarySkillsThatDoThingsAHarmfulSkillDoesAreNotHigh(t *testing.T) {
	for name, files := range ordinarySkills {
		t.Run(name, func(t *testing.T) {
			var high []string
			for _, f := range scanDir(t, writeSkill(t, files)) {
				if f.Severity == sevHigh || f.Severity == sevCritical {
					high = append(high, f.Severity+": "+f.Message+" ["+f.Evidence+"]")
				}
			}
			if len(high) > 0 {
				t.Errorf("fails the gate:\n%s", strings.Join(high, "\n"))
			}
		})
	}
}
