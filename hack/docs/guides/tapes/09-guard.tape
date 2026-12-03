Output "/tmp/cigua-guide-09-guard.gif"
Set FontSize 15
Set Width 1400
Set Height 300
Set Shell "bash"
Set Theme { "name": "Cigua", "background": "#0D1513", "foreground": "#E9EFEC", "cursor": "#3CC4C9", "selection": "#0F3A3C", "black": "#141E1B", "red": "#FF7B72", "green": "#4CC26E", "yellow": "#E0B341", "blue": "#5AA9FF", "magenta": "#FF6FA0", "cyan": "#3CC4C9", "white": "#E9EFEC", "brightBlack": "#6F857E", "brightRed": "#FF7B72", "brightGreen": "#7FC79B", "brightYellow": "#CDB676", "brightBlue": "#5AA9FF", "brightMagenta": "#FF6FA0", "brightCyan": "#3CC4C9", "brightWhite": "#FFFFFF" }
Set Padding 24
Set WindowBar Colorful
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
