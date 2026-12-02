# Thureon plugin image: NVIDIA garak 0.17.1 (Apache-2.0) as a Scanner.
FROM python:3.12-slim
RUN pip install --no-cache-dir garak==0.17.1 && useradd -u 65532 -m scanner
COPY wrap.py /usr/local/bin/thureon-garak
USER 65532
ENTRYPOINT ["python3", "/usr/local/bin/thureon-garak"]
