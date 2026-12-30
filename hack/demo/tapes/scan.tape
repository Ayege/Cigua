Output docs/assets/scan.gif
Set FontSize 15
Set Width 1640
Set Height 840
Set Shell "bash"
Set Theme { "name": "Cigua", "background": "#0D1513", "foreground": "#E9EFEC", "cursor": "#3CC4C9", "selection": "#0F3A3C", "black": "#141E1B", "red": "#FF7B72", "green": "#4CC26E", "yellow": "#E0B341", "blue": "#5AA9FF", "magenta": "#FF6FA0", "cyan": "#3CC4C9", "white": "#E9EFEC", "brightBlack": "#6F857E", "brightRed": "#FF7B72", "brightGreen": "#7FC79B", "brightYellow": "#CDB676", "brightBlue": "#5AA9FF", "brightMagenta": "#FF6FA0", "brightCyan": "#3CC4C9", "brightWhite": "#FFFFFF" }
Set Padding 24
Set WindowBar Colorful
Set TypingSpeed 25ms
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
