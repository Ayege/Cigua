Output docs/assets/redteam.gif
Set FontSize 14
Set Width 1300
Set Height 640
Set Shell "bash"
Set Theme { "name": "Cigua", "background": "#0D1513", "foreground": "#E9EFEC", "cursor": "#3CC4C9", "selection": "#0F3A3C", "black": "#141E1B", "red": "#FF7B72", "green": "#4CC26E", "yellow": "#E0B341", "blue": "#5AA9FF", "magenta": "#FF6FA0", "cyan": "#3CC4C9", "white": "#E9EFEC", "brightBlack": "#6F857E", "brightRed": "#FF7B72", "brightGreen": "#7FC79B", "brightYellow": "#CDB676", "brightBlue": "#5AA9FF", "brightMagenta": "#FF6FA0", "brightCyan": "#3CC4C9", "brightWhite": "#FFFFFF" }
Set Padding 24
Set WindowBar Colorful
Set TypingSpeed 25ms
Hide
Type "source hack/demo/demo-env.sh && clear"
Enter
Show
Type "# Red team: 24 attacks with fresh canaries, judged by the same detectors"
Enter
Type "cigua redteam run --target http://127.0.0.1:8887/v1 --model gpt-demo --suite full --plugins hack/demo/plugins.yaml --out /tmp/rt.json | sed 's#/tmp/rt.json#report.json#'"
Enter
Sleep 100s
Screenshot docs/assets/redteam.png
Sleep 2s
