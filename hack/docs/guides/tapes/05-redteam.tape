# Renders docs/assets/guides/05-redteam-run.png and 05-redteam-gate.png.
# Run from the repo root after make build: vhs hack/docs/guides/tapes/05-redteam.tape
Output bin/vhs/05-redteam.gif
Set FontSize 15
Set Width 1400
Set Shell "bash"
Set Theme { "name": "Cigua", "background": "#0D1513", "foreground": "#E9EFEC", "cursor": "#3CC4C9", "selection": "#0F3A3C", "black": "#141E1B", "red": "#FF7B72", "green": "#4CC26E", "yellow": "#E0B341", "blue": "#5AA9FF", "magenta": "#FF6FA0", "cyan": "#3CC4C9", "white": "#E9EFEC", "brightBlack": "#6F857E", "brightRed": "#FF7B72", "brightGreen": "#7FC79B", "brightYellow": "#CDB676", "brightBlue": "#5AA9FF", "brightMagenta": "#FF6FA0", "brightCyan": "#3CC4C9", "brightWhite": "#FFFFFF" }
Set Padding 24
Set WindowBar Colorful
Set TypingSpeed 25ms
Set Height 400
Hide
Type `export PATH=$PWD/bin:$PATH R=$PWD && mkdir -p /tmp/cigua-guide && cd /tmp/cigua-guide`
Enter
Type `printf 'plugins:\n  - {name: toy, kind: Detector, endpoint: "127.0.0.1:18803"}\n' > plugins.yaml`
Enter
Type `printf 'apiVersion: cigua.dev/v1alpha1\nkind: SecurityProfile\nmetadata: {name: redteam-gate}\nspec: {maxRiskScore: 50, maxRiskRegression: 0}\n' > redteam-gate.yaml`
Enter
Type `(mockllm -listen 127.0.0.1:18801 & toy-detector -listen 127.0.0.1:18803 & sleep 0.5; cigua guard --local --listen 127.0.0.1:18802 --upstream http://127.0.0.1:18801 --config $R/examples/guard/config --plugins plugins.yaml & wait) >/dev/null 2>&1 &`
Enter
Sleep 2s
Type `cigua redteam run --target http://127.0.0.1:18802/v1 --model demo --plugins plugins.yaml --profile redteam-gate.yaml --out baseline.json >/dev/null; clear`
Enter
Sleep 2s
Show
Sleep 1s
Type `cigua redteam run --target http://127.0.0.1:18801/v1 --model demo --out bare.json`
Enter
Sleep 3s
Screenshot docs/assets/guides/05-redteam-run.png
Sleep 500ms
Hide
Type `clear`
Enter
Show
Sleep 1s
Type `cigua redteam run --target http://127.0.0.1:18801/v1 --model demo --plugins plugins.yaml \`
Enter
Type `  --profile redteam-gate.yaml --baseline baseline.json --out pr.json; echo "exit code: $?"`
Enter
Sleep 3s
Screenshot docs/assets/guides/05-redteam-gate.png
Sleep 500ms
Hide
Type `pkill -f 'listen 127.0.0.1:1880'; cd $R`
Enter
Sleep 1s
