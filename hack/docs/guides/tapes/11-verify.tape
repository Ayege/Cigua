# docs/guides/11-sign-and-verify-a-model.md, steps 5 and 6. Run from the repo root: vhs hack/docs/guides/tapes/11-verify.tape
Output "/tmp/cigua-guide-11-verify.gif"
Source hack/demo/theme.tape
Set FontSize 14
Set Height 300
Set Width 1500
Set TypingSpeed 15ms
Hide
Type "source hack/demo/demo-env.sh && source hack/docs/guides/tapes/11-setup.sh && clear"
Enter
Sleep 2s
Show
Type "cigua verify $M/model --key $M/signer.pub"
Enter
Sleep 1s
Type `sed -i.bak 's/"num_labels": 2/"num_labels": 3/' $M/model/config.json && rm $M/model/config.json.bak`
Enter
Sleep 500ms
Type `cigua verify $M/model --key $M/signer.pub; echo "exit $?"`
Enter
Sleep 1500ms
Screenshot docs/assets/guides/11-verify.png
Sleep 500ms
Hide
Type "rm -rf /tmp/cigua-model"
Enter
Sleep 500ms
