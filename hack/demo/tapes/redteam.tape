Output docs/assets/redteam.gif
Set FontSize 14
Set Width 1300
Set Height 640
Set Shell "bash"
Set Theme "TokyoNight"
Set Padding 24
Set WindowBar Colorful
Set TypingSpeed 25ms
Hide
Type "source hack/demo/demo-env.sh && clear"
Enter
Show
Type "# Red team: 24 attacks with fresh canaries, judged by the same detectors"
Enter
Type "thureon redteam run --target http://127.0.0.1:8887/v1 --model gpt-demo --suite full --plugins hack/demo/plugins.yaml --out /tmp/rt.json | sed 's#/tmp/rt.json#report.json#'"
Enter
Sleep 100s
Screenshot docs/assets/redteam.png
Sleep 2s
