# docs/guides/01-getting-started.md, step 7. Run from the repo root: vhs hack/docs/guides/tapes/01-coverage.tape
Output "/tmp/cigua-guide-01-coverage.gif"
Source hack/demo/theme.tape
Set FontSize 13
Set Width 1400
Set Height 790
Set TypingSpeed 20ms
Hide
Type "export PATH=$PWD/bin:$PATH && clear"
Enter
Show
Type "./bin/cigua coverage --config examples/guard/config --plugins examples/guard/plugins.yaml"
Enter
Sleep 12s
Screenshot docs/assets/guides/01-coverage.png
Sleep 1s
