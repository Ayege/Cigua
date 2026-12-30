Output docs/assets/posture.gif
Source hack/demo/theme.tape
Set Width 1280
Set Height 540
Hide
Type "source hack/demo/demo-env.sh && clear"
Enter
Show
Type "# AI-SPM: inventory and posture (also --cluster, --otlp, --custodian)"
Enter
Type "cigua inventory --path examples/vulnerable-agent-repo && cigua posture --path examples/vulnerable-agent-repo"
Enter
Wait+Screen@120s /posture findings/
Sleep 1s
Screenshot docs/assets/posture.png
Sleep 2s
