# Renders docs/assets/guides/06-inventory.png and 06-posture.png.
# Run from the repo root after make build (needs network for the hidden
# threat-intel sync): vhs hack/docs/guides/tapes/06-posture.tape
Output bin/vhs/06-posture.gif
Set FontSize 15
Set Width 1720
Set Shell "bash"
Set Theme { "name": "Cigua", "background": "#0D1513", "foreground": "#E9EFEC", "cursor": "#3CC4C9", "selection": "#0F3A3C", "black": "#141E1B", "red": "#FF7B72", "green": "#4CC26E", "yellow": "#E0B341", "blue": "#5AA9FF", "magenta": "#FF6FA0", "cyan": "#3CC4C9", "white": "#E9EFEC", "brightBlack": "#6F857E", "brightRed": "#FF7B72", "brightGreen": "#7FC79B", "brightYellow": "#CDB676", "brightBlue": "#5AA9FF", "brightMagenta": "#FF6FA0", "brightCyan": "#3CC4C9", "brightWhite": "#FFFFFF" }
Set Padding 24
Set WindowBar Colorful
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
