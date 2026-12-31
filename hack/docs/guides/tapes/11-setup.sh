# Hidden setup for the 11 tape: steps 1-3 of docs/guides/11-sign-and-verify-a-model.md.
# Source it from the repo root inside a vhs tape.
M=/tmp/cigua-model
rm -rf $M && mkdir -p $M/model
cat > $M/model/config.json <<'J'
{"model_type": "bert", "hidden_size": 768, "num_labels": 2}
J
printf 'fake weights for the guide\n' > $M/model/model.safetensors
cat > $M/model/tokenizer.json <<'J'
{"version": "1.0", "model": {"type": "WordPiece"}}
J
./bin/cigua keygen --out $M/signer >/dev/null
./bin/cigua sign $M/model --key $M/signer.key >/dev/null
