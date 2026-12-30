# docs/guides/02-scan-in-ci.md, step 3. Run from the repo root: vhs hack/docs/guides/tapes/02-gate-fail.tape
Output "/tmp/cigua-guide-02-gate-fail.gif"
Source hack/demo/theme.tape
Set FontSize 14
Set Width 1640
Set Height 290
Set TypingSpeed 15ms
Hide
Type "export PATH=$PWD/bin:$PATH && rm -rf /tmp/my-agent && mkdir -p /tmp/my-agent/.cigua"
Enter
Type `printf '{\n  "mcpServers": {\n    "filesystem": {\n      "command": "npx",\n      "args": ["-y", "@modelcontextprotocol/server-filesystem", "./docs"]\n    }\n  }\n}\n' > /tmp/my-agent/.mcp.json`
Enter
Type `printf 'apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata:\n  name: my-agent\nspec:\n  failOn: medium\n' > /tmp/my-agent/.cigua/profile.yaml && clear`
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
