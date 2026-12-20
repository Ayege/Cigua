#!/bin/sh
# Run on the rented GPU machine. It serves one open model on 127.0.0.1 only, so
# nothing is reachable from the internet; the laptop reaches it through an SSH
# tunnel. No Cigua code, key or policy is copied to this machine.
set -eu
MODEL="${MODEL:?set MODEL, for example Qwen/Qwen2.5-32B-Instruct-AWQ}"
REVISION="${REVISION:?set REVISION to the commit of the weights on the model page}"
pip install --quiet vllm
pip show vllm | sed -n 2p
# The flag that caps the answer length has changed between vLLM releases:
# check it against `vllm serve --help` of the version installed.
exec vllm serve "$MODEL" --revision "$REVISION" \
  --host 127.0.0.1 --port 8000 \
  --max-model-len 16384 \
  --override-generation-config '{"max_new_tokens": 600}'
