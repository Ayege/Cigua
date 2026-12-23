Output docs/assets/agents.gif
Set FontSize 15
Set Width 1000
Set Height 540
Set Shell "bash"
Set Theme { "name": "Cigua", "background": "#0D1513", "foreground": "#E9EFEC", "cursor": "#3CC4C9", "selection": "#0F3A3C", "black": "#141E1B", "red": "#FF7B72", "green": "#4CC26E", "yellow": "#E0B341", "blue": "#5AA9FF", "magenta": "#FF6FA0", "cyan": "#3CC4C9", "white": "#E9EFEC", "brightBlack": "#6F857E", "brightRed": "#FF7B72", "brightGreen": "#7FC79B", "brightYellow": "#CDB676", "brightBlue": "#5AA9FF", "brightMagenta": "#FF6FA0", "brightCyan": "#3CC4C9", "brightWhite": "#FFFFFF" }
Set Padding 24
Set WindowBar Colorful
Set TypingSpeed 25ms
Hide
Type "source hack/demo/demo-env.sh && clear"
Enter
Show
Type "# Agent security: MCP tool calls and tool results through the guard"
Enter
Type "hack/demo/agent-demo.sh"
Enter
Wait+Screen@120s /exec_shell[\s\S]*default block/
Sleep 1s
Screenshot docs/assets/agents.png
Sleep 3s
