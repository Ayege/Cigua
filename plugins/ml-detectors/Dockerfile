# syntax=docker/dockerfile:1.7
# Cigua Detector plugin: ml-detectors 0.8.0 (ADR-0006, ADR-0017), CPU only.
# Presidio (MIT) and Hugging Face classifiers for prompt injection, personal
# data, secrets, toxicity, topics, grounding and URLs.
#
# The model weights are in the image, each file pinned by revision and
# SHA-256: the ones the scorecards bench/scorecards/ml-detectors@0.8.0.* were
# measured on. The plugin pods have no egress, so nothing is fetched at start.
# The translation pass (CIGUA_TRANSLATE=1) and a model of your own
# (CIGUA_MODEL_*, ADR-0079) need models that are not here: mount them.
#
# Build from the repository root (the image is several GB: 2.4 GB are weights):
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
# Horizon-Labs/prompt-injection-guard-small (Apache-2.0, prompt injection)
ADD --chmod=0444 --checksum=sha256:d6264037c9aa4b3d821c1c9a0329572033adbdb622788ecca91c3636066d9622 https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/resolve/e06f9626dc214338093993e1ac7a6bc687b1a555/config.json /hub/models--Horizon-Labs--prompt-injection-guard-small/snapshots/e06f9626dc214338093993e1ac7a6bc687b1a555/config.json
ADD --chmod=0444 --checksum=sha256:f60c7f0cb7af48f610ae0f20e799f5f3e4c18765b5a02d82f832672c905ecfe0 https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/resolve/e06f9626dc214338093993e1ac7a6bc687b1a555/model.safetensors /hub/models--Horizon-Labs--prompt-injection-guard-small/snapshots/e06f9626dc214338093993e1ac7a6bc687b1a555/model.safetensors
ADD --chmod=0444 --checksum=sha256:baec30ea10906f16adb8c18af7a34023002c1746542612b8b41c9f09e1351351 https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/resolve/e06f9626dc214338093993e1ac7a6bc687b1a555/special_tokens_map.json /hub/models--Horizon-Labs--prompt-injection-guard-small/snapshots/e06f9626dc214338093993e1ac7a6bc687b1a555/special_tokens_map.json
ADD --chmod=0444 --checksum=sha256:d7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1 https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/resolve/e06f9626dc214338093993e1ac7a6bc687b1a555/tokenizer.json /hub/models--Horizon-Labs--prompt-injection-guard-small/snapshots/e06f9626dc214338093993e1ac7a6bc687b1a555/tokenizer.json
ADD --chmod=0444 --checksum=sha256:ea349495764b24570b4560fe2e4a557e5c0a47e6bce782c2409b1d6445cf8633 https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/resolve/e06f9626dc214338093993e1ac7a6bc687b1a555/tokenizer_config.json /hub/models--Horizon-Labs--prompt-injection-guard-small/snapshots/e06f9626dc214338093993e1ac7a6bc687b1a555/tokenizer_config.json
# patronus-studio/wolf-defender-prompt-injection (Apache-2.0, prompt injection)
ADD --chmod=0444 --checksum=sha256:68dc71fe2d289cd9246cc05b0185129f93ab8b5c20a6d16e7c1c9de5d6d704f3 https://huggingface.co/patronus-studio/wolf-defender-prompt-injection/resolve/5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6/config.json /hub/models--patronus-studio--wolf-defender-prompt-injection/snapshots/5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6/config.json
ADD --chmod=0444 --checksum=sha256:eddf329923a902a80d4778446f300c8a59842c35c42392dd91b778b033c50f8e https://huggingface.co/patronus-studio/wolf-defender-prompt-injection/resolve/5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6/model.safetensors /hub/models--patronus-studio--wolf-defender-prompt-injection/snapshots/5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6/model.safetensors
ADD --chmod=0444 --checksum=sha256:7cf83385f6801f5a3af8cd6361a898b3d91975d12b5fd1a5230b0d39eeb42589 https://huggingface.co/patronus-studio/wolf-defender-prompt-injection/resolve/5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6/special_tokens_map.json /hub/models--patronus-studio--wolf-defender-prompt-injection/snapshots/5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6/special_tokens_map.json
ADD --chmod=0444 --checksum=sha256:609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f https://huggingface.co/patronus-studio/wolf-defender-prompt-injection/resolve/5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6/tokenizer.json /hub/models--patronus-studio--wolf-defender-prompt-injection/snapshots/5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6/tokenizer.json
ADD --chmod=0444 --checksum=sha256:8543003966f82acd7df22e0c90739b2fe399c7c87931b008a99c920419697588 https://huggingface.co/patronus-studio/wolf-defender-prompt-injection/resolve/5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6/tokenizer_config.json /hub/models--patronus-studio--wolf-defender-prompt-injection/snapshots/5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6/tokenizer_config.json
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
