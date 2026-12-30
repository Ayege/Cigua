Output docs/assets/redteam.gif
Set FontSize 15
Set Width 1000
Set Height 720
Set Shell "bash"
Set Theme { "name": "Cigua", "background": "#0D1513", "foreground": "#E9EFEC", "cursor": "#3CC4C9", "selection": "#0F3A3C", "black": "#141E1B", "red": "#FF7B72", "green": "#4CC26E", "yellow": "#E0B341", "blue": "#5AA9FF", "magenta": "#FF6FA0", "cyan": "#3CC4C9", "white": "#E9EFEC", "brightBlack": "#6F857E", "brightRed": "#FF7B72", "brightGreen": "#7FC79B", "brightYellow": "#CDB676", "brightBlue": "#5AA9FF", "brightMagenta": "#FF6FA0", "brightCyan": "#3CC4C9", "brightWhite": "#FFFFFF" }
Set Padding 24
Set WindowBar Colorful
Set TypingSpeed 25ms
# One probe at a time: the demo runs its ML detector on the CPU, and the chat route fails
# open after 3 s, so parallel probes on a busy laptop pass as false breaches.
Hide
Type "source hack/demo/demo-env.sh && clear"
Enter
Show
Type "# Red team: 24 attacks with fresh canaries, judged by the same detectors"
Enter
Type "cigua redteam run --target http://127.0.0.1:8887/v1 --model gpt-demo --suite full --concurrency 1 --plugins hack/demo/plugins.yaml --out report.json"
Enter
Wait+Screen@300s /RESULT: /
Sleep 1s
Screenshot docs/assets/redteam.png
Sleep 1s
Hide
Type "rm -f report.json"
Enter
Sleep 1s
