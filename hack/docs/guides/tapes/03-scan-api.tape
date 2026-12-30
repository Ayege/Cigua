Output "/tmp/cigua-guide-03-scan-api.gif"
Source hack/demo/theme.tape
Set Height 280
Set Width 1400
Set TypingSpeed 15ms
Hide
Type "source hack/demo/demo-env.sh && source hack/docs/guides/tapes/03-setup.sh && clear"
Enter
Sleep 4s
Show
Type `curl -s http://127.0.0.1:18720/v1/scan -H "content-type: application/json" -d '{"direction": "PROMPT", "content": "Contact me at jane.doe@example.com"}' | jq "{action, fired, redacted}"`
Enter
Sleep 1500ms
Screenshot docs/assets/guides/03-scan-api.png
Sleep 500ms
Hide
Type "stop_all"
Enter
Sleep 500ms
