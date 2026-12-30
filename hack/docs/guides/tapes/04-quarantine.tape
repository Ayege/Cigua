Output "/tmp/cigua-guide-04-quarantine.gif"
Source hack/demo/theme.tape
Set Height 300
Set Width 1400
Set TypingSpeed 15ms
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
