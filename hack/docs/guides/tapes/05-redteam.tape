# Renders docs/assets/guides/05-redteam-run.png and 05-redteam-gate.png.
# Run from the repo root after make build: vhs hack/docs/guides/tapes/05-redteam.tape
Output bin/vhs/05-redteam.gif
Source hack/demo/theme.tape
Set Width 1400
Set TypingSpeed 25ms
Set Height 400
Hide
Type `export PATH=$PWD/bin:$PATH R=$PWD && mkdir -p /tmp/cigua-guide && cd /tmp/cigua-guide`
Enter
Type `printf 'plugins:\n  - {name: toy, kind: Detector, endpoint: "127.0.0.1:18803"}\n' > plugins.yaml`
Enter
Type `printf 'apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata: {name: redteam-gate}\nspec: {maxRiskScore: 50, maxRiskRegression: 0}\n' > redteam-gate.yaml`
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
