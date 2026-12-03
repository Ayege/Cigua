Output "/tmp/cigua-guide-04-quarantine.gif"
Set Height 420
Set FontSize 15
Set Width 1400
Set Shell "bash"
Set Theme { "name": "Cigua", "background": "#0D1513", "foreground": "#E9EFEC", "cursor": "#3CC4C9", "selection": "#0F3A3C", "black": "#141E1B", "red": "#FF7B72", "green": "#4CC26E", "yellow": "#E0B341", "blue": "#5AA9FF", "magenta": "#FF6FA0", "cyan": "#3CC4C9", "white": "#E9EFEC", "brightBlack": "#6F857E", "brightRed": "#FF7B72", "brightGreen": "#7FC79B", "brightYellow": "#CDB676", "brightBlue": "#5AA9FF", "brightMagenta": "#FF6FA0", "brightCyan": "#3CC4C9", "brightWhite": "#FFFFFF" }
Set Padding 24
Set WindowBar Colorful
Set TypingSpeed 15ms
Hide
Hide
Type "source hack/demo/demo-env.sh && source hack/docs/guides/tapes/04-setup.sh && clear"
Enter
Sleep 4s
Show
Type `cigua agent quarantine --agent spiffe://acme.dev/ns/support/agent-1 --reason "suspected prompt injection, INC-2207" --api http://127.0.0.1:18740`
Enter
Sleep 1s
Type `toolcall lookup_article '{"id": "42"}' | jq -c "{action, reasons}"`
Enter
Sleep 800ms
Type `cigua agent release --agent spiffe://acme.dev/ns/support/agent-1 --api http://127.0.0.1:18740`
Enter
Sleep 800ms
Type `toolcall lookup_article '{"id": "42"}' | jq -c "{action}"`
Enter
Sleep 1500ms
Screenshot docs/assets/guides/04-quarantine.png
Sleep 500ms
Hide
Type "stop_all"
Enter
Sleep 500ms
