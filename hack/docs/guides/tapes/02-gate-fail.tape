# docs/guides/02-scan-in-ci.md, step 3. Run from the repo root: vhs hack/docs/guides/tapes/02-gate-fail.tape
Output "/tmp/cigua-guide-02-gate-fail.gif"
Set FontSize 14
Set Width 1640
Set Height 290
Set Shell "bash"
Set Theme { "name": "Cigua", "background": "#0D1513", "foreground": "#E9EFEC", "cursor": "#3CC4C9", "selection": "#0F3A3C", "black": "#141E1B", "red": "#FF7B72", "green": "#4CC26E", "yellow": "#E0B341", "blue": "#5AA9FF", "magenta": "#FF6FA0", "cyan": "#3CC4C9", "white": "#E9EFEC", "brightBlack": "#6F857E", "brightRed": "#FF7B72", "brightGreen": "#7FC79B", "brightYellow": "#CDB676", "brightBlue": "#5AA9FF", "brightMagenta": "#FF6FA0", "brightCyan": "#3CC4C9", "brightWhite": "#FFFFFF" }
Set Padding 24
Set WindowBar Colorful
Set TypingSpeed 15ms
Hide
Type "export PATH=$PWD/bin:$PATH && rm -rf /tmp/my-agent && mkdir -p /tmp/my-agent/.cigua"
Enter
Type `printf '{\n  "mcpServers": {\n    "filesystem": {\n      "command": "npx",\n      "args": ["-y", "@modelcontextprotocol/server-filesystem", "./docs"]\n    }\n  }\n}\n' > /tmp/my-agent/.mcp.json`
Enter
Type `printf 'apiVersion: cigua.dev/v1alpha1\nkind: SecurityProfile\nmetadata:\n  name: my-agent\nspec:\n  failOn: medium\n' > /tmp/my-agent/.cigua/profile.yaml && clear`
Enter
Show
Type `./bin/cigua ci /tmp/my-agent --profile /tmp/my-agent/.cigua/profile.yaml --sarif /tmp/my-agent/cigua.sarif; echo "exit code: $?"`
Enter
Sleep 3s
Screenshot docs/assets/guides/02-gate-fail.png
Sleep 1s
Hide
Type "rm -rf /tmp/my-agent"
Enter
