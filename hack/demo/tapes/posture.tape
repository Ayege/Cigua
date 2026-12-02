Output docs/assets/posture.gif
Set FontSize 14
Set Width 1500
Set Height 560
Set Shell "bash"
Set Theme "TokyoNight"
Set Padding 24
Set WindowBar Colorful
Set TypingSpeed 25ms
Hide
Type "source hack/demo/demo-env.sh && clear"
Enter
Show
Type "# AI-SPM: inventory and posture (also --cluster, --otlp, --custodian)"
Enter
Type "thureon inventory --path examples/vulnerable-agent-repo && thureon posture --path examples/vulnerable-agent-repo"
Enter
Sleep 5s
Screenshot docs/assets/posture.png
Sleep 2s
