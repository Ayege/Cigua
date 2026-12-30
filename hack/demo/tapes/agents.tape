Output docs/assets/agents.gif
Source hack/demo/theme.tape
Set Width 1000
Set Height 540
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
