Output docs/assets/guard.gif
Source hack/demo/theme.tape
Set Width 1000
Set Height 540
Hide
Type "source hack/demo/demo-env.sh && clear"
Enter
Show
Type "# Runtime guard: every prompt and response inspected in-line"
Enter
Type "hack/demo/guard-demo.sh"
Enter
Wait+Screen@120s /Clean request[\s\S]*ALLOWED/
Sleep 1s
Screenshot docs/assets/guard.png
Sleep 3s
