Output "/tmp/cigua-guide-04-agent.gif"
Source hack/demo/theme.tape
Set Height 300
Set Width 1400
Set TypingSpeed 15ms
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
