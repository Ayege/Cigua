Output "/tmp/cigua-guide-10-plugin.gif"
Source hack/demo/theme.tape
Set Width 1400
Set Height 560
Set TypingSpeed 15ms
Hide
Type "source hack/demo/demo-env.sh && source hack/docs/guides/tapes/10-setup.sh && clear"
Enter
# uv installs the plugin's dependencies in the hidden setup.
Sleep 25s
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
