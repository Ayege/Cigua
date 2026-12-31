# docs/guides/12-search-findings-and-decisions.md, steps 4 and 5. Run from the repo root: vhs hack/docs/guides/tapes/12-findings.tape
Output "/tmp/cigua-guide-12-findings.gif"
Source hack/demo/theme.tape
Set FontSize 13
Set Height 300
Set Width 1500
Set TypingSpeed 15ms
Hide
Type "source hack/demo/demo-env.sh && source hack/docs/guides/tapes/12-setup.sh && clear"
Enter
Sleep 8s
Show
Type "cigua findings 'since:1h'"
Enter
Sleep 1500ms
Type "cigua findings 'severity>=high'"
Enter
Sleep 1500ms
Screenshot docs/assets/guides/12-findings.png
Sleep 500ms
Hide
Type "stop_all"
Enter
Sleep 500ms
