# Thureon plugin image: NVIDIA garak (Apache-2.0) as a Scanner. The version is
# pinned in requirements.txt (Dependabot proposes upgrades). Build context: this directory.
FROM python:3.12-slim
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && useradd -u 65532 -m scanner
COPY wrap.py /usr/local/bin/thureon-garak
USER 65532
ENTRYPOINT ["python3", "/usr/local/bin/thureon-garak"]
