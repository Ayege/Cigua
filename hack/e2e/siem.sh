#!/usr/bin/env bash
# SIEM delivery e2e (maturity plan 11.3 exit, ADR-0037).
# Runs the OpenTelemetry Collector (contrib) with deploy/otel/siem/base.yaml,
# tls.yaml (a throwaway CA) and the Splunk, Elastic and Datadog files, pointed
# at local fakes of the three intake APIs, posts one OCSF finding CloudEvent
# over https the way Cigua's publisher does, and checks that all three
# received it. Also checks that the receiver refuses events without the
# shared Authorization header and in plain http, and that the exporters queue
# on disk: an event accepted while all three APIs are down is delivered once
# they are back, and to Splunk and Elastic also when the collector was killed
# in between (the Datadog exporter keeps it in memory). With mtls.yaml a second
# collector requires a client certificate from its own CA on top of the
# header: no certificate and one from another CA fail the handshake, and a
# valid one without the header is still refused.
# Needs: python3, curl, openssl, and either otelcol-contrib on PATH or Docker
# (OTELCOL_IMAGE, default the pinned contrib image below).
# SIEM_STATIC_ONLY=1 stops after the configuration checks (no collector).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
WORK=$(mktemp -d)
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; [ -n "${CID:-}" ] && docker rm -f "$CID" >/dev/null 2>&1; [ -n "${MCID:-}" ] && docker rm -f "$MCID" >/dev/null 2>&1; [ -n "${KEEP:-}" ] && echo "kept $WORK" && return; rm -rf "$WORK"; }
trap cleanup EXIT
fail=0
check() { if [ "$2" = "$3" ]; then printf '  PASS %-50s %s\n' "$1" "$3"; else printf '  FAIL %-50s want %s, got %s\n' "$1" "$2" "$3"; fail=1; fi; }
wait_http() { for _ in $(seq 150); do curl -sf "$1" >/dev/null 2>&1 && return 0; sleep 0.2; done; echo "timeout: $1"; exit 1; }

# Static: the receiver authenticates senders and every exporter queues on
# disk. These need no collector, so they run first.
SIEM=deploy/otel/siem
has() { grep -qE -- "$2" "$1" && echo yes || echo no; }
echo "==> configuration"
check "receiver requires a header from the environment" yes "$(has $SIEM/base.yaml '^[^#]*required_header:.*\$\{env:CIGUA_SIEM_AUTHORIZATION\}')"
check "file_storage extension is enabled" yes "$(has $SIEM/base.yaml '^  extensions: \[.*file_storage')"
check "mtls.yaml requires client certificates from a CA file" yes "$(has $SIEM/mtls.yaml '^      client_ca_file: .*\$\{env:CIGUA_SIEM_CLIENT_CA_DIR')"
check "mtls.yaml reads the CA again when it changes" yes "$(has $SIEM/mtls.yaml '^      client_ca_file_reload: true')"
check "mtls.yaml leaves the shared header required" no "$(has $SIEM/mtls.yaml '^[^#]*required_header')"
check "the mtls component loads mtls.yaml and mounts the client CA" yes "$(has $SIEM/mtls/kustomization.yaml 'value: --config=/etc/otelcol/config/mtls.yaml')"
check "the Kubernetes manifest does not load mtls.yaml by itself" no "$(has $SIEM/kubernetes/collector.yaml 'mtls.yaml')"
check "tls.yaml serves the receiver over TLS" yes "$(has $SIEM/tls.yaml '^      cert_file: .*\$\{env:CIGUA_SIEM_TLS_DIR')"
# The Kubernetes manifest (run on kind by siem-k8s.sh) always serves
# TLS, and its ConfigMap holds every config a destination can name.
check "the Kubernetes manifest loads tls.yaml" yes "$(has $SIEM/kubernetes/collector.yaml '^ +- --config=/etc/otelcol/config/tls.yaml$')"
for f in $SIEM/*.yaml; do
  [ "${f##*/}" = kustomization.yaml ] || check "kustomization ships ${f##*/}" yes "$(has $SIEM/kustomization.yaml "^      - ${f##*/}\$")"
done
for f in splunk elastic datadog sentinel sentinel-dcr sentinel-eventhub secops securitylake securitylake-firehose; do
  check "$f: sending queue on disk" yes "$(has $SIEM/$f.yaml '^[^#]*storage: file_storage')"
  check "$f: no in-memory batch processor before the queue" no "$(has $SIEM/$f.yaml '^[^#]*processors: \[.*batch')"
done
for f in splunk datadog securitylake sentinel-dcr sentinel-eventhub securitylake-firehose; do check "$f: retries a failed export" yes "$(has $SIEM/$f.yaml '^    retry_on_failure:.*enabled: true')"; done
check "elastic: retries a failed export" yes "$(has $SIEM/elastic.yaml '^    retry:.*enabled: true')"
# Files that add an extension restate the list (lists replace each other on
# merge): they must keep the disk queue and the health check.
for f in sentinel-dcr sentinel-eventhub; do
  check "$f: keeps base.yaml's extensions" yes "$(has $SIEM/$f.yaml '^  extensions: \[health_check, file_storage, azure_auth\]')"
  check "$f: Entra credentials come from the environment" yes "$(has $SIEM/$f.yaml '^[^#]*client_secret: "\$\{env:AZURE_CLIENT_SECRET\}"')"
done
# Security Lake takes one OCSF class per source: the pipeline must unwrap the
# CloudEvent and drop everything but Detection Findings before the exporter.
check "securitylake-firehose: unwraps and filters before export" yes "$(has $SIEM/securitylake-firehose.yaml '^      processors: \[memory_limiter, transform/ocsf_finding, filter/detection_finding\]')"
check "securitylake-firehose: sends the bare OCSF JSON" yes "$(has $SIEM/securitylake-firehose.yaml '^    raw_log: true')"
# Cloud-side templates: well-formed, and the Glue schema names only fields the
# OCSF presenter emits.
if command -v python3 >/dev/null; then
  check "azure templates are valid JSON" yes "$(python3 -c 'import json,sys; [json.load(open(f)) for f in sys.argv[1:]]; print("yes")' $SIEM/azure/*.json 2>/dev/null || echo no)"
  check "glue columns are fields the presenter emits" yes "$(python3 - "$SIEM/aws/securitylake-firehose.cfn.yaml" adapters/present/ocsf/ocsf.go <<'PY' 2>/dev/null || echo no
import re, sys
cols = re.findall(r"^\s+- (?:\{)?Name: ([a-z_]+)", open(sys.argv[1]).read(), re.M)
src = open(sys.argv[2]).read()
missing = [c for c in cols if '"%s"' % c not in src]
print("yes" if cols and not missing else "no: %s" % missing)
PY
)"
fi
[ $fail = 0 ] || { echo "==> siem e2e: FAIL (configuration)"; exit 1; }
[ -n "${SIEM_STATIC_ONLY:-}" ] && { echo "==> siem e2e: PASS (configuration only)"; exit 0; }

FAKE=50281
OTELCOL_IMAGE=${OTELCOL_IMAGE:-otel/opentelemetry-collector-contrib:0.166.0}

# One fake for all three intake APIs; it records which API received the
# finding id.
cat >"$WORK/fake.py" <<'EOF'
import http.server, json, sys
seen = open(sys.argv[2], "a")
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.headers.get("Content-Encoding") == "gzip":
            import gzip; body = gzip.decompress(body)
        text = body.decode("utf-8", "replace")
        api = "splunk" if self.path.startswith("/services/collector") else "elastic" if "_bulk" in self.path else "datadog" if "/api/v2/logs" in self.path else ""
        if api and "cigua-e2e-finding" in text:
            seen.write(api + "\n"); seen.flush()
        for case in "outage", "restart":
            if api and "cigua-e2e-" + case in text:
                seen.write(case + "-" + api + "\n"); seen.flush()
        if "cigua-e2e-refused" in text:
            seen.write("refused\n"); seen.flush()
        reply = {}
        if api == "elastic":
            n = sum(1 for l in text.splitlines() if l.strip()) // 2
            reply = {"took": 1, "errors": False, "items": [{"create": {"status": 201}}] * max(n, 1)}
        b = json.dumps(reply).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        b = b'{"version":{"number":"8.15.0"},"valid":true}'
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
EOF
start_fake() { python3 "$WORK/fake.py" $FAKE "$WORK/seen" & FAKE_PID=$!; PIDS+=($FAKE_PID); }
start_fake

HOST=127.0.0.1
AUTH="Bearer cigua-e2e-token"
QUEUE=$WORK/queue
mkdir -p "$QUEUE" && chmod 777 "$QUEUE"   # the image runs as a non-root user
# The receiver's certificate (tls.yaml): tls.crt and tls.key for localhost,
# from a throwaway CA the client trusts.
. "$ROOT/hack/lib/pki.sh"
TLS=$WORK/tls
pki_ca "$TLS" && pki_cert "$TLS" tls DNS:localhost
ENVS=(SPLUNK_HEC_TOKEN=t SPLUNK_INDEX=main ELASTIC_API_KEY=k DD_API_KEY=k DD_SITE=datadoghq.com "CIGUA_SIEM_AUTHORIZATION=$AUTH")
FILES=(base tls splunk elastic datadog)
start_collector() {
  if command -v otelcol-contrib >/dev/null; then
    CFG=(); for f in "${FILES[@]}"; do CFG+=(--config "deploy/otel/siem/$f.yaml"); done
    env "${ENVS[@]}" CIGUA_SIEM_QUEUE_DIR="$QUEUE" CIGUA_SIEM_TLS_DIR="$TLS" SPLUNK_HEC_URL=http://$HOST:$FAKE/services/collector ELASTIC_URL=http://$HOST:$FAKE DD_LOGS_URL=http://$HOST:$FAKE \
      otelcol-contrib "${CFG[@]}" >>"$WORK/otel.log" 2>&1 & COL_PID=$!; PIDS+=("$COL_PID")
  else
    HOST=host.docker.internal
    CFG=(); for f in "${FILES[@]}"; do CFG+=(--config "/siem/$f.yaml"); done
    args=(); for e in "${ENVS[@]}"; do args+=(-e "$e"); done
    CID=$(docker run -d -p 8088:8088 -p 13133:13133 --add-host host.docker.internal:host-gateway -v "$ROOT/deploy/otel/siem:/siem:ro" -v "$QUEUE:/queue" -v "$TLS:/tls:ro" \
      -e CIGUA_SIEM_QUEUE_DIR=/queue -e CIGUA_SIEM_TLS_DIR=/tls "${args[@]}" \
      -e SPLUNK_HEC_URL=http://$HOST:$FAKE/services/collector -e ELASTIC_URL=http://$HOST:$FAKE -e DD_LOGS_URL=http://$HOST:$FAKE \
      "$OTELCOL_IMAGE" "${CFG[@]}")
  fi
}
# kill_collector stops it with SIGKILL: only what is on disk survives.
kill_collector() {
  if [ -n "${CID:-}" ]; then docker rm -f "$CID" >/dev/null; CID=""; else kill -KILL "$COL_PID"; wait "$COL_PID" 2>/dev/null || true; fi
}
start_collector
wait_http http://127.0.0.1:13133/

# post ID [curl options]: one OCSF finding CloudEvent over https; prints the
# HTTP status.
post() {
  local id=$1; shift
  curl -s -o /dev/null -w '%{http_code}' -XPOST --cacert "$TLS/ca.crt" https://localhost:8088/events -H 'Content-Type: application/cloudevents+json' "$@" -d '{
  "specversion":"1.0","id":"'"$id"'","source":"cigua/guard","type":"dev.cigua.finding.v1",
  "data":{"class_uid":2004,"finding_info":{"uid":"'"$id"'","title":"Direct prompt injection"},"severity_id":4}}' || true
}
echo "==> senders are authenticated, over TLS only"
check "plain http is refused" 400 "$(curl -s -o /dev/null -w '%{http_code}' -XPOST http://127.0.0.1:8088/events -H "Authorization: $AUTH" -d '{}' || true)"
check "event without the header is refused" 401 "$(post cigua-e2e-refused)"
check "event with a wrong header is refused" 401 "$(post cigua-e2e-refused -H 'Authorization: Bearer wrong')"
echo "==> post one OCSF finding CloudEvent"
check "event with the header is accepted" 200 "$(post cigua-e2e-finding -H "Authorization: $AUTH")"

for _ in $(seq 60); do [ "$(grep -v refused "$WORK/seen" 2>/dev/null | sort -u | wc -l | tr -d ' ')" = 3 ] && break; sleep 0.5; done
for api in splunk elastic datadog; do
  check "finding reached $api" yes "$(grep -qx "$api" "$WORK/seen" 2>/dev/null && echo yes || echo no)"
done
check "refused events reached no SIEM" no "$(grep -qx refused "$WORK/seen" 2>/dev/null && echo yes || echo no)"
check "the sending queues are on disk" yes "$([ -n "$(ls -A "$QUEUE")" ] && echo yes || echo no)"

# Two outages: the APIs are gone when the event arrives. In the second the
# collector is killed before they are back, so only the disk holds the event.
# outage CASE: posts the event with the APIs down and waits past the exporters'
# 5 s batch and a failed first try.
outage() {
  kill "$FAKE_PID"; wait "$FAKE_PID" 2>/dev/null || true
  check "$1: an event is accepted while the APIs are down" 200 "$(post "cigua-e2e-$1" -H "Authorization: $AUTH")"
  sleep 8
}
# reached CASE API...: each API gets the event within two minutes.
reached() {
  local case=$1 api; shift
  for api in "$@"; do
    for _ in $(seq 240); do grep -qx "$case-$api" "$WORK/seen" && break; sleep 0.5; done
    check "$case: the event reached $api" yes "$(grep -qx "$case-$api" "$WORK/seen" && echo yes || echo no)"
  done
}
echo "==> outage"
outage outage
start_fake
reached outage splunk elastic datadog
echo "==> outage and restart"
outage restart
kill_collector
check "restart: the event reached no API before it" no "$(grep -q '^restart-' "$WORK/seen" && echo yes || echo no)"
start_fake
start_collector
wait_http http://127.0.0.1:13133/
reached restart splunk elastic
# The Datadog exporter takes events off the disk queue into its own memory, so
# a crash during a Datadog outage loses them (datadog.yaml says so).
sleep 10
grep -qx restart-datadog "$WORK/seen" && echo "  NOTE restart: datadog got the event too; correct datadog.yaml if every run does"

# mTLS: a second collector with mtls.yaml on port 8089, the same
# Splunk fake behind it. Its client CA is not the one that signs the
# receiver's certificate.
echo "==> mTLS on the receiver"
pki_ca "$WORK/clients" && pki_cert "$WORK/clients" publisher "DNS:cigua-guard"
pki_ca "$WORK/foreign" && pki_cert "$WORK/foreign" publisher "DNS:cigua-guard"
MFILES=(base tls mtls splunk)
if command -v otelcol-contrib >/dev/null; then
  CFG=(); for f in "${MFILES[@]}"; do CFG+=(--config "deploy/otel/siem/$f.yaml"); done
  env "${ENVS[@]}" CIGUA_SIEM_QUEUE_DIR="$WORK/queue-mtls" CIGUA_SIEM_TLS_DIR="$TLS" CIGUA_SIEM_CLIENT_CA_DIR="$WORK/clients" SPLUNK_HEC_URL=http://$HOST:$FAKE/services/collector \
    otelcol-contrib "${CFG[@]}" --set "receivers::webhook_event::endpoint=0.0.0.0:8089" --set "extensions::health_check::endpoint=0.0.0.0:13134" >"$WORK/otel-mtls.log" 2>&1 & PIDS+=($!)
else
  mkdir -p "$WORK/queue-mtls" && chmod 777 "$WORK/queue-mtls"
  CFG=(); for f in "${MFILES[@]}"; do CFG+=(--config "/siem/$f.yaml"); done
  MCID=$(docker run -d -p 8089:8088 --add-host host.docker.internal:host-gateway -v "$ROOT/deploy/otel/siem:/siem:ro" -v "$WORK/queue-mtls:/queue" -v "$TLS:/tls:ro" -v "$WORK/clients:/client-ca:ro" \
    -e CIGUA_SIEM_QUEUE_DIR=/queue -e CIGUA_SIEM_TLS_DIR=/tls -e CIGUA_SIEM_CLIENT_CA_DIR=/client-ca "${args[@]}" \
    -e SPLUNK_HEC_URL=http://$HOST:$FAKE/services/collector "$OTELCOL_IMAGE" "${CFG[@]}")
fi
# mpost ID [curl options]: like post, to the mTLS collector; 000 is a failed
# handshake.
mpost() {
  local id=$1; shift
  curl -s -o /dev/null -w '%{http_code}' -XPOST --cacert "$TLS/ca.crt" https://localhost:8089/events -H 'Content-Type: application/cloudevents+json' "$@" -d '{"specversion":"1.0","id":"'"$id"'","source":"cigua/guard","type":"dev.cigua.finding.v1","data":{"class_uid":2004}}' || true
}
for _ in $(seq 150); do [ "$(mpost cigua-e2e-mtls -H "Authorization: $AUTH" --cert "$WORK/clients/publisher.crt" --key "$WORK/clients/publisher.key")" = 200 ] && break; sleep 0.2; done
check "a client certificate of the client CA and the header: accepted" 200 "$(mpost cigua-e2e-mtls -H "Authorization: $AUTH" --cert "$WORK/clients/publisher.crt" --key "$WORK/clients/publisher.key")"
check "no client certificate: the handshake fails" 000 "$(mpost cigua-e2e-mtls -H "Authorization: $AUTH")"
check "a certificate of another CA: the handshake fails" 000 "$(mpost cigua-e2e-mtls -H "Authorization: $AUTH" --cert "$WORK/foreign/publisher.crt" --key "$WORK/foreign/publisher.key")"
check "a valid certificate without the header is still refused" 401 "$(mpost cigua-e2e-mtls --cert "$WORK/clients/publisher.crt" --key "$WORK/clients/publisher.key")"
[ -z "${MCID:-}" ] || docker rm -f "$MCID" >/dev/null 2>&1
[ $fail = 0 ] && echo "==> siem e2e: PASS" || { echo "==> siem e2e: FAIL"; [ -f "$WORK/otel.log" ] && tail -30 "$WORK/otel.log"; exit 1; }
