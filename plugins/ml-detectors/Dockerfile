# syntax=docker/dockerfile:1.7
# Cigua Detector plugin: ml-detectors 0.6.0 (ADR-0006, ADR-0017), CPU only.
# Presidio (MIT) and Hugging Face classifiers for prompt injection, personal
# data, secrets, toxicity, topics, grounding and URLs.
#
# The model weights are in the image, each file pinned by revision and
# SHA-256: the ones the scorecards bench/scorecards/ml-detectors@0.6.0.* were
# measured on. The plugin pods have no egress, so nothing is fetched at start.
# A model of your own (CIGUA_MODEL_*, ADR-0079) is not here: mount it.
#
# Build from the repository root (the image is several GB: 4.3 GB are weights):
#   docker build -f plugins/ml-detectors/Dockerfile -t cigua-ml-detectors .
# Run with no network, a read-only root and a writable /tmp:
#   docker run --rm --network none --read-only --tmpfs /tmp:size=256m \
#     --memory 6g --pids-limit 512 cigua-ml-detectors
ARG PYTHON_IMAGE=python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.11.7@sha256:240fb85ab0f263ef12f492d8476aa3a2e4e1e333f7d67fbdd923d00a506a516a

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src/plugins/ml-detectors
COPY sdk/python /src/sdk/python
COPY plugins/ml-detectors/pyproject.toml plugins/ml-detectors/uv.lock ./
RUN uv sync --frozen --no-dev --no-editable --python /usr/local/bin/python3

# The layout of the Hugging Face cache, so the plugin finds its default models
# by name and reports the measured version (a local path would be a +byo build).
FROM scratch AS models
# protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0, prompt injection)
ADD --chmod=0444 --checksum=sha256:dc046d04c9b0ada7ae6f1dc89c465801799acdf0c9a6aab8c15a1b2d5ca4e91f https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/90c9989b1a342275dd0d1a95aad283c04e075671/added_tokens.json /hub/models--protectai--deberta-v3-base-prompt-injection-v2/snapshots/90c9989b1a342275dd0d1a95aad283c04e075671/added_tokens.json
ADD --chmod=0444 --checksum=sha256:05079f4735092040b780d459027afab413faa6eeb66a548571a58832304b60bb https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/90c9989b1a342275dd0d1a95aad283c04e075671/config.json /hub/models--protectai--deberta-v3-base-prompt-injection-v2/snapshots/90c9989b1a342275dd0d1a95aad283c04e075671/config.json
ADD --chmod=0444 --checksum=sha256:6521cb8d0ac08148c81464899c424e6148fcc62befa371089fa4061d8b6e0424 https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/90c9989b1a342275dd0d1a95aad283c04e075671/model.safetensors /hub/models--protectai--deberta-v3-base-prompt-injection-v2/snapshots/90c9989b1a342275dd0d1a95aad283c04e075671/model.safetensors
ADD --chmod=0444 --checksum=sha256:9463f61e1b109a8eb4688b829260d7c6b1e6dff04c98ff7269bb89e2b92369b9 https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/90c9989b1a342275dd0d1a95aad283c04e075671/special_tokens_map.json /hub/models--protectai--deberta-v3-base-prompt-injection-v2/snapshots/90c9989b1a342275dd0d1a95aad283c04e075671/special_tokens_map.json
ADD --chmod=0444 --checksum=sha256:c679fbf93643d19aab7ee10c0b99e460bdbc02fedf34b92b05af343b4af586fd https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/90c9989b1a342275dd0d1a95aad283c04e075671/spm.model /hub/models--protectai--deberta-v3-base-prompt-injection-v2/snapshots/90c9989b1a342275dd0d1a95aad283c04e075671/spm.model
ADD --chmod=0444 --checksum=sha256:f0a66ad0d735d8dca9ecac4ff50fcdef4bb6adbadd2941a926844844d2c2059b https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/90c9989b1a342275dd0d1a95aad283c04e075671/tokenizer.json /hub/models--protectai--deberta-v3-base-prompt-injection-v2/snapshots/90c9989b1a342275dd0d1a95aad283c04e075671/tokenizer.json
ADD --chmod=0444 --checksum=sha256:557b3d33d3f41b81ad769244e506549e98a1857d41dd58160aacd4d98d710b5a https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/90c9989b1a342275dd0d1a95aad283c04e075671/tokenizer_config.json /hub/models--protectai--deberta-v3-base-prompt-injection-v2/snapshots/90c9989b1a342275dd0d1a95aad283c04e075671/tokenizer_config.json
# katanemo/Arch-Guard (MIT, prompt injection)
ADD --chmod=0444 --checksum=sha256:395f368bcba035a37d4a187ecf3b66647d8e2d5c6af84e14930e85280aa60f0a https://huggingface.co/katanemo/Arch-Guard/resolve/b4118acd7c60814e9c38211026155cb48a668a32/config.json /hub/models--katanemo--Arch-Guard/snapshots/b4118acd7c60814e9c38211026155cb48a668a32/config.json
ADD --chmod=0444 --checksum=sha256:17c7bb07f48d2bc17732337e5c99562cc9da42320e564d141050624c0b7c4c49 https://huggingface.co/katanemo/Arch-Guard/resolve/b4118acd7c60814e9c38211026155cb48a668a32/model.safetensors /hub/models--katanemo--Arch-Guard/snapshots/b4118acd7c60814e9c38211026155cb48a668a32/model.safetensors
ADD --chmod=0444 --checksum=sha256:b2f1b2f15f29a6b6d9d6ea4eca1675d2c231a71477f151d48f79cc83a625ba21 https://huggingface.co/katanemo/Arch-Guard/resolve/b4118acd7c60814e9c38211026155cb48a668a32/special_tokens_map.json /hub/models--katanemo--Arch-Guard/snapshots/b4118acd7c60814e9c38211026155cb48a668a32/special_tokens_map.json
ADD --chmod=0444 --checksum=sha256:b62eef09f53b32da7928f88221ed3fd3c5b1364cee7d0e7ee5ec1bf492b9a63d https://huggingface.co/katanemo/Arch-Guard/resolve/b4118acd7c60814e9c38211026155cb48a668a32/tokenizer.json /hub/models--katanemo--Arch-Guard/snapshots/b4118acd7c60814e9c38211026155cb48a668a32/tokenizer.json
ADD --chmod=0444 --checksum=sha256:b907bcdcd399b6e77164a4a6347297fca9bd97f209b90606ed9900e46785ffa5 https://huggingface.co/katanemo/Arch-Guard/resolve/b4118acd7c60814e9c38211026155cb48a668a32/tokenizer_config.json /hub/models--katanemo--Arch-Guard/snapshots/b4118acd7c60814e9c38211026155cb48a668a32/tokenizer_config.json
# unitary/toxic-bert (Apache-2.0, toxicity)
ADD --chmod=0444 --checksum=sha256:a45f41c1f62793e4d6468d85c40e06f1e59343c7910600c60d465b74dbb3ccfb https://huggingface.co/unitary/toxic-bert/resolve/4d6c22e74ba2fdd26bc4f7238f50766b045a0d94/config.json /hub/models--unitary--toxic-bert/snapshots/4d6c22e74ba2fdd26bc4f7238f50766b045a0d94/config.json
ADD --chmod=0444 --checksum=sha256:2c272885d24138df70bff1b3cd944a999bd6b41dad33209730aa8ba074f6ad09 https://huggingface.co/unitary/toxic-bert/resolve/4d6c22e74ba2fdd26bc4f7238f50766b045a0d94/model.safetensors /hub/models--unitary--toxic-bert/snapshots/4d6c22e74ba2fdd26bc4f7238f50766b045a0d94/model.safetensors
ADD --chmod=0444 --checksum=sha256:303df45a03609e4ead04bc3dc1536d0ab19b5358db685b6f3da123d05ec200e3 https://huggingface.co/unitary/toxic-bert/resolve/4d6c22e74ba2fdd26bc4f7238f50766b045a0d94/special_tokens_map.json /hub/models--unitary--toxic-bert/snapshots/4d6c22e74ba2fdd26bc4f7238f50766b045a0d94/special_tokens_map.json
ADD --chmod=0444 --checksum=sha256:8823984edea41294b27aac79047c15d33909ac913ecdbcbd30e139326226d29a https://huggingface.co/unitary/toxic-bert/resolve/4d6c22e74ba2fdd26bc4f7238f50766b045a0d94/tokenizer_config.json /hub/models--unitary--toxic-bert/snapshots/4d6c22e74ba2fdd26bc4f7238f50766b045a0d94/tokenizer_config.json
ADD --chmod=0444 --checksum=sha256:07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3 https://huggingface.co/unitary/toxic-bert/resolve/4d6c22e74ba2fdd26bc4f7238f50766b045a0d94/vocab.txt /hub/models--unitary--toxic-bert/snapshots/4d6c22e74ba2fdd26bc4f7238f50766b045a0d94/vocab.txt
# MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33 (MIT, topics and grounding)
ADD --chmod=0444 --checksum=sha256:dc046d04c9b0ada7ae6f1dc89c465801799acdf0c9a6aab8c15a1b2d5ca4e91f https://huggingface.co/MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33/resolve/262ae02f29173eec1c250f90804dc7edc677dcff/added_tokens.json /hub/models--MoritzLaurer--deberta-v3-xsmall-zeroshot-v1.1-all-33/snapshots/262ae02f29173eec1c250f90804dc7edc677dcff/added_tokens.json
ADD --chmod=0444 --checksum=sha256:dc6de98193d85d4c45f96724e6dd3672b897af3f1592e02625b9a71be795887b https://huggingface.co/MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33/resolve/262ae02f29173eec1c250f90804dc7edc677dcff/config.json /hub/models--MoritzLaurer--deberta-v3-xsmall-zeroshot-v1.1-all-33/snapshots/262ae02f29173eec1c250f90804dc7edc677dcff/config.json
ADD --chmod=0444 --checksum=sha256:56b89067a4e60362f498f39b7067020911618fad37d64fa23a5f959a04fd4080 https://huggingface.co/MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33/resolve/262ae02f29173eec1c250f90804dc7edc677dcff/model.safetensors /hub/models--MoritzLaurer--deberta-v3-xsmall-zeroshot-v1.1-all-33/snapshots/262ae02f29173eec1c250f90804dc7edc677dcff/model.safetensors
ADD --chmod=0444 --checksum=sha256:311de3f4eed9d76a43bf0d71f10e62e086ca65ccce9f15d5da0d2098bf519ecc https://huggingface.co/MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33/resolve/262ae02f29173eec1c250f90804dc7edc677dcff/special_tokens_map.json /hub/models--MoritzLaurer--deberta-v3-xsmall-zeroshot-v1.1-all-33/snapshots/262ae02f29173eec1c250f90804dc7edc677dcff/special_tokens_map.json
ADD --chmod=0444 --checksum=sha256:c679fbf93643d19aab7ee10c0b99e460bdbc02fedf34b92b05af343b4af586fd https://huggingface.co/MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33/resolve/262ae02f29173eec1c250f90804dc7edc677dcff/spm.model /hub/models--MoritzLaurer--deberta-v3-xsmall-zeroshot-v1.1-all-33/snapshots/262ae02f29173eec1c250f90804dc7edc677dcff/spm.model
ADD --chmod=0444 --checksum=sha256:05402ffae6dd382a8491b1d29bfc139bec5d332662e86a026f433ce54c25c202 https://huggingface.co/MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33/resolve/262ae02f29173eec1c250f90804dc7edc677dcff/tokenizer.json /hub/models--MoritzLaurer--deberta-v3-xsmall-zeroshot-v1.1-all-33/snapshots/262ae02f29173eec1c250f90804dc7edc677dcff/tokenizer.json
ADD --chmod=0444 --checksum=sha256:d8d3bb123b99317634d5ee3d1d2d8b2ddb01510a0654687fc2639a5347a7291f https://huggingface.co/MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33/resolve/262ae02f29173eec1c250f90804dc7edc677dcff/tokenizer_config.json /hub/models--MoritzLaurer--deberta-v3-xsmall-zeroshot-v1.1-all-33/snapshots/262ae02f29173eec1c250f90804dc7edc677dcff/tokenizer_config.json
# facebook/m2m100_418M (MIT, translation to English)
ADD --chmod=0444 --checksum=sha256:df0ae43e4e4b0d7e3c97b7f447857a70ef6b6a2aa1f145cedbcc730d95f67134 https://huggingface.co/facebook/m2m100_418M/resolve/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/config.json /hub/models--facebook--m2m100_418M/snapshots/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/config.json
ADD --chmod=0444 --checksum=sha256:aed76366507333ddbb8bd49960f23c82fe6446b3319a46a54befdb45324ccf61 https://huggingface.co/facebook/m2m100_418M/resolve/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/generation_config.json /hub/models--facebook--m2m100_418M/snapshots/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/generation_config.json
ADD --chmod=0444 --checksum=sha256:d907ea45e4e4b9db163382a6674f6218b3c59566fe06d77f4055c208b4e87ed1 https://huggingface.co/facebook/m2m100_418M/resolve/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/pytorch_model.bin /hub/models--facebook--m2m100_418M/snapshots/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/pytorch_model.bin
ADD --chmod=0444 --checksum=sha256:d8f7c76ed2a5e0822be39f0a4f95a55eb19c78f4593ce609e2edbc2aea4d380a https://huggingface.co/facebook/m2m100_418M/resolve/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/sentencepiece.bpe.model /hub/models--facebook--m2m100_418M/snapshots/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/sentencepiece.bpe.model
ADD --chmod=0444 --checksum=sha256:c1a4f86c3874d279ae1b2a05162858db5dd6c61665d84223ed886cbcff08fda6 https://huggingface.co/facebook/m2m100_418M/resolve/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/special_tokens_map.json /hub/models--facebook--m2m100_418M/snapshots/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/special_tokens_map.json
ADD --chmod=0444 --checksum=sha256:a53e6aa83da0b82565ed90c3849056307a9453843322ac5b8439ec4b9497fe48 https://huggingface.co/facebook/m2m100_418M/resolve/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/tokenizer_config.json /hub/models--facebook--m2m100_418M/snapshots/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/tokenizer_config.json
ADD --chmod=0444 --checksum=sha256:b6e77e474aeea8f441363aca7614317c06381f3eacfe10fb9856d5081d1074cc https://huggingface.co/facebook/m2m100_418M/resolve/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/vocab.json /hub/models--facebook--m2m100_418M/snapshots/55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636/vocab.json

FROM ${PYTHON_IMAGE}
RUN useradd -u 65532 -M -s /usr/sbin/nologin detector
COPY --from=build /opt/venv /opt/venv
COPY --from=models /hub /opt/models/hub
# refs/main names the revision of each model, as the cache does after a download.
RUN cd /opt/models/hub && for m in models--*; do mkdir "$m/refs" && ls "$m/snapshots" | tr -d '\n' > "$m/refs/main"; done \
 && find /opt/models -type d -exec chmod 0555 {} + && find /opt/models -name main -exec chmod 0444 {} +
COPY plugins/ml-detectors/detector.py /app/
RUN chmod 0444 /app/detector.py
ENV PATH=/opt/venv/bin:$PATH TMPDIR=/tmp HOME=/tmp PYTHONDONTWRITEBYTECODE=1 \
    HF_HUB_CACHE=/opt/models/hub HF_HUB_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1
USER 65532:65532
EXPOSE 50062
ENTRYPOINT ["python3", "/app/detector.py", "0.0.0.0:50062"]
