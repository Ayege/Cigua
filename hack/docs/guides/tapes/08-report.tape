# Renders docs/assets/guides/08-report.png (guide 08, steps 5 and 6).
# Run from the repo root after make build: vhs hack/docs/guides/tapes/08-report.tape
Output "/tmp/cigua-08-report.gif"
Source hack/demo/theme.tape
Set FontSize 14
Set Width 1640
Set Height 340
Set TypingSpeed 5ms
Hide
Type "export PATH=$PWD/bin:$PATH D=/tmp/cigua-evidence && rm -rf $D && mkdir -p $D && cigua keygen --out $D/signer >/dev/null && cigua audit append --log $D/audit --actor alice --action approve --subject refund-42 >/dev/null && cigua audit checkpoint --log $D/audit --key $D/signer.key >/dev/null && cigua bom --path examples/clean-agent-repo > $D/aibom.json && clear"
Enter
Show
Type "cigua compliance report --framework eu-ai-act --register examples/compliance/register.yaml \"
Enter
Type "  --config examples/guard/config --plugins examples/guard/plugins.yaml --bench bench/scorecards \"
Enter
Type "  --bom $D/aibom.json --audit $D/audit --audit-key $D/signer.pub --key $D/signer.key -o $D/eu-ai-act"
Enter
Sleep 2s
Type "cigua compliance verify $D/eu-ai-act --key $D/signer.pub"
Enter
Sleep 1s
Type "grep '| gap |' $D/eu-ai-act/report.md | cut -c1-150"
Enter
Sleep 1500ms
Screenshot docs/assets/guides/08-report.png
Sleep 500ms
