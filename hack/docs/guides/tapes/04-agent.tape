Output "/tmp/cigua-guide-04-agent.gif"
Set Height 400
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
Type `call lookup_page '{"url": "https://acme.example/q3"}'`
Enter
Sleep 800ms
Type `call delete_records '{"table": "customers"}' | jq -c "{detections, reasons}"`
Enter
Sleep 800ms
Type `call read_file '{"path": "notes/../../secrets.txt"}' | jq -c "{detections, reasons}"`
Enter
Sleep 800ms
Type `call lookup_page '{"url": "https://evil.example/q3"}' | jq -c "{detections, reasons}"`
Enter
Sleep 800ms
Type `call refund '{"order": "A-1001", "amount": 40}' | jq -c "{approval_ids}"`
Enter
Sleep 1500ms
Screenshot docs/assets/guides/04-agent.png
Sleep 500ms
Hide
Type "stop_all"
Enter
Sleep 500ms
