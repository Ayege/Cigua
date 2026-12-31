# docs/guides/13-inspect-images-documents-and-audio.md, step 4. Run from the repo root: vhs hack/docs/guides/tapes/13-inspect.tape
Output "/tmp/cigua-guide-13-inspect.gif"
Source hack/demo/theme.tape
Set FontSize 14
Set Height 320
Set Width 1400
Set TypingSpeed 15ms
Hide
Type "source hack/demo/demo-env.sh && source hack/docs/guides/tapes/13-setup.sh && clear"
Enter
Sleep 6s
Show
Type `inspect "$(chatfile $F/invoice.pdf application/pdf)"`
Enter
Sleep 2s
Screenshot docs/assets/guides/13-inspect.png
Sleep 500ms
Hide
Type "stop_all"
Enter
Sleep 500ms
