Output "/tmp/cigua-guide-04-approvals.gif"
Set Height 860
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
Type `toolcall refund '{"order": "A-1001", "amount": 40}' > /dev/null`
Enter
Sleep 500ms
Type "clear"
Enter
Type `cigua approvals list --api http://127.0.0.1:18740`
Enter
Sleep 1s
Type `cigua approvals approve "$(cigua approvals list --api http://127.0.0.1:18740 | jq -r ".approvals[0].id")" --api http://127.0.0.1:18740 --reason "customer ticket 4411" | jq -c "{id, status, approver}"`
Enter
Sleep 1s
Type `toolcall refund '{"order": "A-1001", "amount": 40}' | jq -c "{action}"`
Enter
Sleep 1500ms
Screenshot docs/assets/guides/04-approvals.png
Sleep 500ms
Hide
Type "stop_all"
Enter
Sleep 500ms
