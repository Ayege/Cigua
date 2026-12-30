Output "/tmp/cigua-guide-04-approvals.gif"
Source hack/demo/theme.tape
Set Height 600
Set Width 1400
Set TypingSpeed 15ms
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
