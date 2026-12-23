# Cigua plugin image: NVIDIA garak (Apache-2.0) as a Scanner. The version is
# pinned in requirements.in, and every package with its hashes in
# requirements.txt (`make plugin-deps`; Dependabot proposes upgrades). Build
# context: this directory.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt && useradd -u 65532 -m scanner
COPY wrap.py /usr/local/bin/cigua-garak
USER 65532
ENTRYPOINT ["python3", "/usr/local/bin/cigua-garak"]
