Output "/tmp/cigua-guide-10-plugin.gif"
Set FontSize 15
Set Width 1400
Set Height 560
Set Shell "bash"
Set Theme { "name": "Cigua", "background": "#0D1513", "foreground": "#E9EFEC", "cursor": "#3CC4C9", "selection": "#0F3A3C", "black": "#141E1B", "red": "#FF7B72", "green": "#4CC26E", "yellow": "#E0B341", "blue": "#5AA9FF", "magenta": "#FF6FA0", "cyan": "#3CC4C9", "white": "#E9EFEC", "brightBlack": "#6F857E", "brightRed": "#FF7B72", "brightGreen": "#7FC79B", "brightYellow": "#CDB676", "brightBlue": "#5AA9FF", "brightMagenta": "#FF6FA0", "brightCyan": "#3CC4C9", "brightWhite": "#FFFFFF" }
Set Padding 24
Set WindowBar Colorful
Set TypingSpeed 15ms
Hide
Type "source hack/demo/demo-env.sh && source hack/docs/guides/tapes/10-setup.sh && clear"
Enter
Sleep 8s
Show
Sleep 1s
Type './bin/cigua plugin verify --endpoint 127.0.0.1:18680'
Enter
Sleep 2s
Type 'chat "How do I rotate an API token?"'
Enter
Sleep 1s
Type 'chat "Why does acme_live_4f9Q2kZr8TbW1xYc7NdLm3PsVh6GuJa0 return 401?"'
Enter
Sleep 1s
Sleep 1500ms
Screenshot docs/assets/guides/10-plugin.png
Sleep 500ms
Hide
Type "stop_all"
Enter
Sleep 500ms
