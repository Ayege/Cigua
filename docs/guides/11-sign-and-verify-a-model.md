# Sign and verify a model

A model file is code you are about to run. If someone swaps a weight file,
adds a pickle or edits a config between training and deployment, you want
to know before it loads. In this guide you sign a model directory with your
own key, verify it, and then watch Cigua catch a changed file, an added
file, a removed file, a signature made with someone else's key and a forged
signature. Each of them fails with `CG-SC-003`, "Unsigned or unverified
model".

> **Status:** preview. Built from source and not part of v0.1, which is the scanner and the CI gate.
>
> **Time:** 10 minutes
>
> **You need:** the binaries from [Before you start](README.md#before-you-start)
> (`make build` is enough), `jq` and `python3`. No network, Docker or cluster.
>
> **You'll learn:**
> - how `cigua sign` records every file of a model in a signed manifest;
> - how `cigua verify` checks the signature and the files, and what each
>   failure means;
> - how to rotate keys and leave files out of the signature on purpose.

All commands run from the repository root. They write to one scratch
directory, so set it once in your shell:

```sh
export M=/tmp/cigua-model
mkdir -p $M/model
```

## How signing works

`cigua sign` follows the [OpenSSF model-signing](https://github.com/sigstore/model-transparency)
(OMS v1.0) layout. It hashes every file of the model with SHA-256, writes
the list of names and digests into an in-toto statement, and signs that
statement with your ECDSA P-256 key in a DSSE envelope. The subject digest
covers the whole ordered list, so one changed byte, one extra file or one
missing file changes it.

`cigua verify` does the reverse. It checks the envelope against the public
keys you trust, then hashes the files on disk again and compares them with
the signed list. Either check can fail; both report `CG-SC-003`.

## 1. Create a model

Use a small stand-in for a real model directory: a config, a weights file
and a tokenizer.

```sh
cat > $M/model/config.json <<'EOF'
{"model_type": "bert", "hidden_size": 768, "num_labels": 2}
EOF
printf 'fake weights for the guide\n' > $M/model/model.safetensors
cat > $M/model/tokenizer.json <<'EOF'
{"version": "1.0", "model": {"type": "WordPiece"}}
EOF
ls $M/model
```

You should see:

```text
config.json
model.safetensors
tokenizer.json
```

A real model works the same way, whatever its size or format.

## 2. Create a signing key

```sh
./bin/cigua keygen --out $M/signer
```

You should see:

```text
wrote /tmp/cigua-model/signer.key (keep secret) and /tmp/cigua-model/signer.pub
```

`signer.key` is the private key (file mode 0600). Keep it in your CI
secret store or a key manager. `signer.pub` is the public key you hand to
everyone who verifies. Both are PEM files that cosign and Kyverno also
read.

## 3. Sign the model

```sh
./bin/cigua sign $M/model --key $M/signer.key
```

You should see:

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
```

The signature goes next to the model as `<path>.sig.json`. Use `-o` to
write it somewhere else. `cigua sign` refuses a directory that contains a
symlink, because a link could point at a file outside the signed tree. It
skips `.git`.

## 4. Look inside the signature

The envelope's payload is the signed statement, base64-encoded. Decode it to
see what you signed:

```sh
jq -r .payload $M/model.sig.json | base64 -d |
  jq '{subject, resources: [.predicate.resources[] | {name, digest}]}'
```

You should see:

```text
{
  "subject": [
    {
      "name": "model",
      "digest": {
        "sha256": "40bd70c718474a334f4b3875ff8f34a3e8f8c619b001cb221345120b4222f3ae"
      }
    }
  ],
  "resources": [
    {
      "name": "config.json",
      "digest": "679a93de747d7d6b7916882e2b045f78b96884f4bbff094a6fac5e1e5c388a2c"
    },
    {
      "name": "model.safetensors",
      "digest": "3f76e1eaab82f5bb93a3cc492f9005f5fcd7cdefb953ddc645c6f16a753989d9"
    },
    {
      "name": "tokenizer.json",
      "digest": "57e581c3649293a7eace115171ac0e4ea5fa44ca2d0eef5f6504cc5c9970ce18"
    }
  ]
}
```

Every file is listed with its own digest. The subject digest is the hash of
that list, and it is the value `cigua sign` printed in short form.

## 5. Verify the model

```sh
./bin/cigua verify $M/model --key $M/signer.pub
```

You should see:

```text
OK /tmp/cigua-model/model: signature and contents verified
```

This is the check to run before you load or deploy a model.

## 6. Change a file

Edit one value in the config, as an attacker who wants a different
behavior might:

```sh
cp $M/model/config.json $M/config.json.orig
sed -i.bak 's/"num_labels": 2/"num_labels": 3/' $M/model/config.json && rm $M/model/config.json.bak
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

You should see:

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: modified "config.json" (CG-SC-003)
exit 1
```

![Terminal: cigua verify prints OK for the signed model; after one value in config.json is changed it prints FAIL, names the modified file with CG-SC-003 and exits 1](../assets/guides/11-verify.png)

The message names each file that differs from the signed resources, quoted,
up to eight of each kind. Put the original back, and the model verifies again:

```sh
cp $M/config.json.orig $M/model/config.json
./bin/cigua verify $M/model --key $M/signer.pub
```

```text
OK /tmp/cigua-model/model: signature and contents verified
```

## 7. Add or remove a file

A new file is caught as surely as a changed one. Drop a pickle into the
model directory, check, and take it out again:

```sh
printf 'not really a pickle\n' > $M/model/extra.pkl
./bin/cigua verify $M/model --key $M/signer.pub
rm $M/model/extra.pkl
```

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: added "extra.pkl" (CG-SC-003)
```

Now move a file out of the directory, check, and move it back:

```sh
mv $M/model/tokenizer.json $M/tokenizer.json
./bin/cigua verify $M/model --key $M/signer.pub
mv $M/tokenizer.json $M/model/tokenizer.json
```

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: removed "tokenizer.json" (CG-SC-003)
```

The names come from the signature's resources, which the signature covers,
so they are read only after the signature verified. The manifest digest
still decides: a file list that matches but a digest that does not fails
too.

## 8. Re-sign with another key

An attacker who can change the files can also run `cigua sign`. They swap
the weights and replace the signature with one made by their own key:

```sh
./bin/cigua keygen --out $M/attacker
printf 'poisoned weights\n' > $M/model/model.safetensors
./bin/cigua sign $M/model --key $M/attacker.key -o $M/model.sig.json
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

You should see:

```text
wrote /tmp/cigua-model/attacker.key (keep secret) and /tmp/cigua-model/attacker.pub
signed /tmp/cigua-model/model (3 files, manifest sha256:35f4cf6ded26) -> /tmp/cigua-model/model.sig.json
FAIL /tmp/cigua-model/model: no signature verified against a trusted key (CG-SC-003)
exit 1
```

The signature itself is valid, but only for the attacker's key. Verification
trusts only the keys you pass with `--key`, so the swap fails. This is why
the public key must come from a source you control, never from next to the
model.

Restore the weights and sign them again with your own key:

```sh
printf 'fake weights for the guide\n' > $M/model/model.safetensors
./bin/cigua sign $M/model --key $M/signer.key
```

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
```

## 9. Forge the signature

Without the private key, the attacker's other option is to edit the signed
statement so that it lists the digests they want. Change one digest in the
payload and keep the old signature bytes:

```sh
python3 - $M/model.sig.json <<'EOF'
import base64, json, sys
path = sys.argv[1]
env = json.load(open(path))
st = json.loads(base64.b64decode(env["payload"]))
st["predicate"]["resources"][1]["digest"] = "0" * 64
env["payload"] = base64.b64encode(json.dumps(st).encode()).decode()
json.dump(env, open(path, "w"))
EOF
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

You should see:

```text
FAIL /tmp/cigua-model/model: no signature verified against a trusted key (CG-SC-003)
exit 1
```

The signature covers the payload, so any edit to it breaks the signature.
Sign the model again to continue:

```sh
./bin/cigua sign $M/model --key $M/signer.key
```

## 10. Rotate keys

`--key` can be repeated. A signature verifies when any trusted key matches,
so during a rotation you trust the old and the new key together:

```sh
./bin/cigua keygen --out $M/signer-2026
./bin/cigua verify $M/model --key $M/signer-2026.pub --key $M/signer.pub
```

You should see:

```text
wrote /tmp/cigua-model/signer-2026.key (keep secret) and /tmp/cigua-model/signer-2026.pub
OK /tmp/cigua-model/model: signature and contents verified
```

Sign new models with the new key, and drop the old public key once no model
you still deploy carries an old signature.

## 11. Leave out files that may change

Some files, such as a model card, change after signing without changing what
the model does. Leave them out with `--ignore`, which takes a file name or a
pattern and can be repeated:

```sh
cat > $M/model/README.md <<'EOF'
# fraud-classifier
Fine-tuned BERT. Owner: ml-platform.
EOF
./bin/cigua sign $M/model --key $M/signer.key --ignore README.md
echo "Evaluation: F1 0.91 on the 2026-12 holdout." >> $M/model/README.md
./bin/cigua verify $M/model --key $M/signer.pub
```

You should see:

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
OK /tmp/cigua-model/model: signature and contents verified
```

The ignore list is part of the signed statement, so whoever verifies
cannot widen it, and neither can an attacker:

```sh
jq -r .payload $M/model.sig.json | base64 -d | jq -c .predicate.serialization
```

```text
{"allow_symlinks":false,"hash_type":"sha256","ignore_paths":["README.md"],"method":"files"}
```

Ignore as little as possible. An ignored file is never checked, so never
ignore anything the model loads.

## 12. Use it in CI and before deployment

`cigua verify` exits with a code your pipeline can act on:

| Exit code | Meaning |
|---|---|
| 0 | The signature verified against a trusted key and every file matches |
| 1 | `FAIL ... (CG-SC-003)`: an untrusted or broken signature, or changed files |
| 2 | A usage error, such as a missing `--key` or an unreadable signature file |

```sh
./bin/cigua verify $M/model; echo "exit $?"
```

```text
usage: cigua verify MODEL_PATH --key signer.pub [--signature model.sig.json]
exit 2
```

So a deployment step is one line: `cigua verify MODEL --key signer.pub`
before the model is pushed or loaded. Sign in the training or release job,
where the private key lives, and verify everywhere else with only the public
key.

## Going further

- **Models in a registry.** `cigua verify` also takes a registry reference
  (`hf://`, `mlflow://`, `kfmr://`, `oci://` or an https URL). The model is
  downloaded to a temporary directory and checked like a local one. Pass
  the signature file with `--signature`, since there is no local
  `<path>.sig.json`. See [Model registries](../integrations.md#model-registries).
- **Admission in Kubernetes.** In a cluster, a model usually ships as a
  modelcar image. A `ScanPolicy` renders into a Kyverno
  `ImageValidatingPolicy` that checks the image's cosign signature and scan
  attestation before a pod starts
  ([ADR-0005](../adr/0005-kyverno-imagevalidatingpolicy.md)). The key pair
  from step 2 is in the format cosign reads.

## Clean up

```sh
rm -rf /tmp/cigua-model
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `no signature verified against a trusted key` | The signature was made with a key you did not pass, or the payload was edited. Check that `--key` names the public half of the key that signed |
| `model contents do not match the signature: modified ...` (or `added`, `removed`) | The files named were changed, added or removed since signing. Restore them, or re-sign if the change is yours |
| `symlink ... is not allowed in a signed model` | Replace the link with the file it points to, or move it out of the model directory |
| `open .../model.sig.json: no such file or directory` | The signature is not next to the model. Pass it with `--signature FILE` |
| `--signature is required for a registry reference` | A registry model has no local signature path. Give the signature file explicitly |
| `base64: invalid option -- d` | Older macOS: use `base64 -D` |

## What you learned

- `cigua sign` hashes every file of a model into an OMS manifest and signs
  it, so a changed, added or removed file breaks verification.
- `cigua verify` trusts only the keys you pass. A signature made with
  another key, or an edited payload, fails as `CG-SC-003`.
- Key rotation is a repeated `--key`, and `--ignore` leaves files out of the
  signature in a way that is itself signed.

## Next steps

- Gate pull requests on scans and upload SARIF:
  [Scan a repository in CI](02-scan-in-ci.md).
- Sign evidence and keep a tamper-evident audit log:
  [Produce compliance evidence](08-compliance-evidence.md).
- What else the supply chain covers (scanning, attestations, admission):
  [architecture](../architecture.md) and the [feature map](../feature-map.md).
