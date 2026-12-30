Output docs/assets/redteam.gif
Source hack/demo/theme.tape
Set Width 1000
Set Height 720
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
