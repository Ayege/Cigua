Output docs/assets/scan.gif
Source hack/demo/theme.tape
Set Width 1640
Set Height 840
# The sample repository is copied out of this one, so the scan runs at the top
# of its own tree, as it would in CI, and names each file as that repository does.
Hide
Type "source hack/demo/demo-env.sh && R=$(mktemp -d) && cp -R examples/vulnerable-agent-repo $R/agent-repo && cd $R/agent-repo && clear"
Enter
Show
Type "# Shift-left: scan an agent repo in CI (MCP configs, Agent Skills, AGENTS.md, models)"
Enter
Type "cigua ci . | cut -c1-150"
Enter
Wait+Screen@120s /RESULT: /
Sleep 1s
Screenshot docs/assets/scan.png
Sleep 1s
Hide
Type "cd - >/dev/null && rm -rf $R"
Enter
Sleep 1s
