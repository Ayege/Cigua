#!/usr/bin/env bash
# Tests docs/guides/11-sign-and-verify-a-model.md: runs its commands in order
# and checks the output the guide shows. The guide writes to /tmp/cigua-model;
# this test uses $WORK. The model files and the forging script are extracted
# from the guide, so the code tested is the code published.
source "$(dirname "$0")/lib.sh"
M="$WORK/cigua-model"
MD=docs/guides/11-sign-and-verify-a-model.md
mkdir -p "$M/model"
# heredoc FILE: body of `cat > $M/FILE <<'EOF'` in the guide.
heredoc() { guide_heredoc "$MD" "\$M/$1"; }

step "1. create a model"
heredoc model/config.json > "$M/model/config.json"
printf 'fake weights for the guide\n' > "$M/model/model.safetensors"
heredoc model/tokenizer.json > "$M/model/tokenizer.json"
run_expect 0 ls "$M/model"
contains "model.safetensors"

step "2. create a signing key"
run_expect 0 cigua keygen --out "$M/signer"
contains "wrote $M/signer.key (keep secret) and $M/signer.pub"
[ "$(stat -c %a "$M/signer.key" 2>/dev/null || stat -f %Lp "$M/signer.key")" = 600 ] || fail "signer.key is not mode 0600"

step "3. sign the model"
run_expect 0 cigua sign "$M/model" --key "$M/signer.key"
contains "signed $M/model (3 files, manifest sha256:40bd70c71847) -> $M/model.sig.json"

step "4. look inside the signature"
OUT="$(jq -r .payload "$M/model.sig.json" | base64 -d |
  jq '{subject, resources: [.predicate.resources[] | {name, digest}]}')"; echo "$OUT"
contains '"sha256": "40bd70c718474a334f4b3875ff8f34a3e8f8c619b001cb221345120b4222f3ae"'
contains '"digest": "679a93de747d7d6b7916882e2b045f78b96884f4bbff094a6fac5e1e5c388a2c"'
contains '"name": "tokenizer.json"'

step "5. verify the model"
run_expect 0 cigua verify "$M/model" --key "$M/signer.pub"
contains "OK $M/model: signature and contents verified"

MISMATCH="FAIL $M/model: model contents do not match the signature:"
UNTRUSTED="FAIL $M/model: no signature verified against a trusted key (CG-SC-003)"

step "6. change a file"
cp "$M/model/config.json" "$M/config.json.orig"
sed -i.bak 's/"num_labels": 2/"num_labels": 3/' "$M/model/config.json" && rm "$M/model/config.json.bak"
run_expect 1 cigua verify "$M/model" --key "$M/signer.pub"
contains "$MISMATCH modified \"config.json\" (CG-SC-003)"
cp "$M/config.json.orig" "$M/model/config.json"
run_expect 0 cigua verify "$M/model" --key "$M/signer.pub"
contains "OK $M/model: signature and contents verified"

step "7. add or remove a file"
printf 'not really a pickle\n' > "$M/model/extra.pkl"
run_expect 1 cigua verify "$M/model" --key "$M/signer.pub"
contains "$MISMATCH added \"extra.pkl\" (CG-SC-003)"
rm "$M/model/extra.pkl"
mv "$M/model/tokenizer.json" "$M/tokenizer.json"
run_expect 1 cigua verify "$M/model" --key "$M/signer.pub"
contains "$MISMATCH removed \"tokenizer.json\" (CG-SC-003)"
mv "$M/tokenizer.json" "$M/model/tokenizer.json"

step "8. re-sign with another key"
run_expect 0 cigua keygen --out "$M/attacker"
printf 'poisoned weights\n' > "$M/model/model.safetensors"
run_expect 0 cigua sign "$M/model" --key "$M/attacker.key" -o "$M/model.sig.json"
contains "signed $M/model (3 files, manifest sha256:35f4cf6ded26) -> $M/model.sig.json"
run_expect 1 cigua verify "$M/model" --key "$M/signer.pub"
contains "$UNTRUSTED"
printf 'fake weights for the guide\n' > "$M/model/model.safetensors"
run_expect 0 cigua sign "$M/model" --key "$M/signer.key"
contains "manifest sha256:40bd70c71847"

step "9. forge the signature"
guide_block "$MD" 'python3 - $M/model.sig.json' > "$WORK/forge.py"
python3 "$WORK/forge.py" "$M/model.sig.json"
run_expect 1 cigua verify "$M/model" --key "$M/signer.pub"
contains "$UNTRUSTED"
run_expect 0 cigua sign "$M/model" --key "$M/signer.key"

step "10. rotate keys"
run_expect 0 cigua keygen --out "$M/signer-2026"
run_expect 1 cigua verify "$M/model" --key "$M/signer-2026.pub"
contains "$UNTRUSTED"
run_expect 0 cigua verify "$M/model" --key "$M/signer-2026.pub" --key "$M/signer.pub"
contains "OK $M/model: signature and contents verified"

step "11. leave out files that may change"
heredoc model/README.md > "$M/model/README.md"
run_expect 0 cigua sign "$M/model" --key "$M/signer.key" --ignore README.md
contains "signed $M/model (3 files, manifest sha256:40bd70c71847) -> $M/model.sig.json"
echo "Evaluation: F1 0.91 on the 2026-12 holdout." >> "$M/model/README.md"
run_expect 0 cigua verify "$M/model" --key "$M/signer.pub"
contains "OK $M/model: signature and contents verified"
OUT="$(jq -r .payload "$M/model.sig.json" | base64 -d | jq -c .predicate.serialization)"; echo "$OUT"
contains '{"allow_symlinks":false,"hash_type":"sha256","ignore_paths":["README.md"],"method":"files"}'

step "12. exit codes"
run_expect 2 cigua verify "$M/model"
contains "usage: cigua verify MODEL_PATH --key signer.pub [--signature model.sig.json]"

step "troubleshooting: a symlink is refused"
ln -s config.json "$M/model/link.json"
run_expect 2 cigua sign "$M/model" --key "$M/signer.key" -o "$WORK/link.sig.json"
contains 'symlink "link.json" is not allowed in a signed model'
rm "$M/model/link.json"

step "troubleshooting: a missing signature file"
run_expect 2 cigua verify "$M/model" --key "$M/signer.pub" --signature "$WORK/nope.sig.json"
contains "no such file or directory"

pass
