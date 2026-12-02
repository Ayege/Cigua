Output docs/assets/scan.gif
Set FontSize 13
Set Width 1460
Set Height 660
Set Shell "bash"
Set Theme "TokyoNight"
Set Padding 24
Set WindowBar Colorful
Set TypingSpeed 25ms
Hide
Type "source hack/demo/demo-env.sh && clear"
Enter
Show
Type "# Shift-left: scan an agent repo in CI (MCP configs, Agent Skills, AGENTS.md, models)"
Enter
Type "cd examples/vulnerable-agent-repo && thureon ci . --sarif /tmp/thureon.sarif | cut -c1-150"
Enter
Sleep 4s
Screenshot docs/assets/scan.png
Sleep 2s
