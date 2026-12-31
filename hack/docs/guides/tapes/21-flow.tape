# docs/guides/21-try-flow-control.md, steps 1 to 3. Run from the repo root: vhs hack/docs/guides/tapes/21-flow.tape
Output "/tmp/cigua-guide-21-flow.gif"
Source hack/demo/theme.tape
Set FontSize 13
Set Height 640
Set Width 1300
Set TypingSpeed 15ms
Hide
Type "source hack/demo/demo-env.sh && clear"
Enter
Sleep 1s
Show
Type "python3 hack/demo/flow-control/demo.py"
Enter
Wait+Screen@60s /Done: the order/
Sleep 1s
Screenshot docs/assets/guides/21-flow.png
Sleep 500ms
