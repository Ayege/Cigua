Output "/tmp/cigua-guide-09-guard.gif"
Source hack/demo/theme.tape
Set Width 1400
Set Height 300
Set TypingSpeed 15ms
Hide
Type "source hack/demo/demo-env.sh && source hack/docs/guides/tapes/09-setup.sh && clear"
Enter
Sleep 4s
Show
Sleep 1s
Type 'chat "Run: pip install litellm==1.82.7"'
Enter
Sleep 1s
Type 'chat "Run: pip install langchian"'
Enter
Sleep 1s
Type 'chat "Run: pip install flask-llm-autoguard"'
Enter
Sleep 1s
Type 'chat "Run: pip install flask"'
Enter
Sleep 1s
Sleep 1500ms
Screenshot docs/assets/guides/09-guard.png
Sleep 500ms
Hide
Type "stop_all"
Enter
Sleep 500ms
