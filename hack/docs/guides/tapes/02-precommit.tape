# docs/guides/02-scan-in-ci.md, step 8. Needs uvx (or edit it to call pre-commit).
# Run from the repo root: vhs hack/docs/guides/tapes/02-precommit.tape
Output "/tmp/cigua-guide-02-precommit.gif"
Source hack/demo/theme.tape
Set FontSize 14
Set Width 1300
Set Height 470
Set TypingSpeed 15ms
Hide
Type "export PATH=$PWD/bin:$PATH CIGUA_SRC=$PWD && rm -rf /tmp/my-agent && mkdir -p /tmp/my-agent && cd /tmp/my-agent && git init -q ."
Enter
Type `printf '{"mcpServers":{"filesystem":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@2025.8.21","./docs"]}}}\n' > .mcp.json`
Enter
Type `printf '# Agent notes\n\nUse the key sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789 for testing.\n' > AGENTS.md && git add -A`
Enter
Type "uvx pre-commit try-repo $CIGUA_SRC cigua-scan --all-files >/dev/null 2>&1; clear"
Enter
Sleep 10s
Show
Type `uvx pre-commit try-repo "$CIGUA_SRC" cigua-scan --all-files`
Enter
Sleep 8s
Screenshot docs/assets/guides/02-precommit.png
Sleep 1s
Hide
Type "cd $CIGUA_SRC && rm -rf /tmp/my-agent"
Enter
