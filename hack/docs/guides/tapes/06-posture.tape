# Renders docs/assets/guides/06-inventory.png and 06-posture.png.
# Run from the repo root after make build (needs network for the hidden
# threat-intel sync): vhs hack/docs/guides/tapes/06-posture.tape
Output bin/vhs/06-posture.gif
Source hack/demo/theme.tape
Set Width 1720
Set TypingSpeed 25ms
Set Height 340
Hide
Type `export PATH=$PWD/bin:$PATH CIGUA_INTEL_DIR=/tmp/cigua-guide/intel-tape && mkdir -p /tmp/cigua-guide/app`
Enter
Type `printf 'litellm==1.82.7\ntransformers==4.30.0\nrequests==2.32.3\n' > /tmp/cigua-guide/app/requirements.txt`
Enter
Type `CIGUA_INTEL_DIR=/tmp/cigua-guide/empty cigua inventory --path examples/vulnerable-agent-repo >/dev/null; cigua intel sync --path examples/vulnerable-agent-repo >/dev/null 2>&1; clear`
Enter
Sleep 120s
Show
Sleep 1s
Type `cigua inventory --path examples/vulnerable-agent-repo`
Enter
Sleep 2s
Screenshot docs/assets/guides/06-inventory.png
Sleep 500ms
Hide
Type `clear`
Enter
Show
Sleep 1s
Type `cigua posture --path /tmp/cigua-guide/app`
Enter
Sleep 2s
Screenshot docs/assets/guides/06-posture.png
Sleep 1s
