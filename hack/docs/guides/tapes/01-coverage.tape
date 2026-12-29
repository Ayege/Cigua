# docs/guides/01-getting-started.md, step 7. Run from the repo root: vhs hack/docs/guides/tapes/01-coverage.tape
Output "/tmp/cigua-guide-01-coverage.gif"
Set FontSize 13
Set Width 1400
Set Height 790
Set Shell "bash"
Set Theme { "name": "Cigua", "background": "#0D1513", "foreground": "#E9EFEC", "cursor": "#3CC4C9", "selection": "#0F3A3C", "black": "#141E1B", "red": "#FF7B72", "green": "#4CC26E", "yellow": "#E0B341", "blue": "#5AA9FF", "magenta": "#FF6FA0", "cyan": "#3CC4C9", "white": "#E9EFEC", "brightBlack": "#6F857E", "brightRed": "#FF7B72", "brightGreen": "#7FC79B", "brightYellow": "#CDB676", "brightBlue": "#5AA9FF", "brightMagenta": "#FF6FA0", "brightCyan": "#3CC4C9", "brightWhite": "#FFFFFF" }
Set Padding 24
Set WindowBar Colorful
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
