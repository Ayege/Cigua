#!/usr/bin/env bash
# The guard edge and gateway-set policy inputs on every shipped gateway
# config (ADR-0042, ADR-0043).
#
# For each config, a client sends x-cigua-route: admin and x-cigua-peer:
# trusted, and the guard must decide on the gateway's values: the route and
# server Envoy routed to. The route "admin" has an MCP OAuth policy (a call
# without a token gets 401) and the server "trusted" may call delete_*; the
# gateway's route has neither, so a 401 or an allowed delete_records means
# the guard took the client's value.
#
# 1. Standalone Envoy (deploy/envoy/envoy-extproc.yaml, Docker): mTLS to the
#    guard, attributes, header removal; then the same requests with a copy
#    of the config that does not remove the headers (the guard ignores them
#    and records them as untrusted); a client without the gateway's
#    certificate cannot open ext_proc.
# 2. Envoy Gateway on kind (deploy/gateway/envoy-gateway/gateway.yaml):
#    a canary for Envoy Gateway issue #9726 (the client certificate reaches
#    Envoy only when a route has a TLS backend), the old route-level
#    RequestHeaderModifier (does the guard see the client's
#    x-cigua-route?), then the shipped config. A pod beside the gateway's
#    proxies cannot open ext_proc without the gateway certificate.
#
# On both, with -session-from-connection (ADR-0044 amendment 4): requests on
# one connection share a session, another connection gets another, and on
# Envoy Gateway with two proxies the session id is recomputed from each
# proxy pod's address, which shows that the instance in it is that pod.
#
# On both, a request of exactly 32 MiB (guard.maxRequestBytes) passes the
# gateway and one byte more gets 413.
#
# Needs: go, curl, python3, openssl, docker; for part 2 also kind, helm,
# kubectl (SKIP_CLUSTER=1 skips it). The cluster is created with its own
# kubeconfig in a temp dir and deleted at the end (KEEP_CLUSTER=1 keeps it);
# the current kubectl context is not touched.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/pki.sh"
. "$ROOT/hack/lib/e2e.sh"
CHECK_WIDTH=66
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
WORK=$(mktemp -d)
ENVOY_IMAGE=${ENVOY_IMAGE:-envoyproxy/envoy:v1.40.2}
# EG_PIN is the version the nightly e2e runs; the compat workflow runs its
# other versions through hack/e2e/components.sh.
EG_PIN=v1.10.1
EG_VERSION=${EG_VERSION:-$EG_PIN}
CLUSTER=${CLUSTER:-cigua-gwin}
KIND_NODE_IMAGE=${KIND_NODE_IMAGE:-}
CURL_IMAGE=${CURL_IMAGE:-curlimages/curl:8.11.1}
GUARD_PORT=${GUARD_PORT:-19702}
UPSTREAM_PORT=${UPSTREAM_PORT:-19799}
ENVOY_PORT=${ENVOY_PORT:-19710}
PIDS=()
PF=()
cleanup() {
  stop_pids ${PIDS[@]+"${PIDS[@]}"} ${PF[@]+"${PF[@]}"}
  docker rm -f cigua-envoy-gwin >/dev/null 2>&1 || true
  if [ -z "${SKIP_CLUSTER:-}" ] && [ -z "${KEEP_CLUSTER:-}" ]; then kind_delete || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
has() { # name needle haystack: PASS when the haystack contains the needle
  if [[ "$3" == *"$2"* ]]; then printf '  PASS %s\n' "$1"; else printf '  FAIL %s\n       want %s in: %.600s\n' "$1" "$2" "$3"; fail=1; fi
}
lacks() { # name needle haystack
  if [[ "$3" != *"$2"* ]]; then printf '  PASS %s\n' "$1"; else printf '  FAIL %s\n       %s in: %.600s\n' "$1" "$2" "$3"; fail=1; fi
}

# The policies: the gateway's route has no MCP OAuth and its server may
# only look things up; the client's "admin" route requires a token, and its
# "trusted" server may delete. SERVER is the gateway's server name.
policies() { # SERVER ROUTE-NAMESPACE
  local ns_line=""
  [ -n "$2" ] && ns_line="  namespace: $2"
  cat <<EOF
apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata: {name: default}
spec: {defaultAction: block, failOn: high}
---
apiVersion: cigua.dev/v1beta1
kind: GatewayPolicy
metadata:
  name: chat
$ns_line
spec: {targetRef: chat, profile: default}
---
apiVersion: cigua.dev/v1beta1
kind: GatewayPolicy
metadata:
  name: admin
$ns_line
spec:
  targetRef: admin
  profile: default
  mcpAuth:
    resource: https://mcp.acme.example/mcp
    issuers:
      - issuer: https://auth.acme.example
        jwks: '{"keys":[{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}]}'
---
apiVersion: cigua.dev/v1beta1
kind: AgentPolicy
metadata: {name: support}
spec:
  agents: ["spiffe://acme.dev/ns/support/*", "spiffe://cluster.local/ns/support/*"]
  allow:
    - {server: "$1", tool: "lookup_*"}
    - {server: "trusted", tool: "delete_*"}
EOF
}

# mcp URL NAME [curl args]: an MCP tools/call with the client's headers.
mcp() {
  local url=$1 name=$2
  shift 2
  curl -s -m 20 -H 'content-type: application/json' -H 'x-cigua-route: admin' -H 'x-cigua-peer: trusted' "$@" \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$name\",\"arguments\":{\"url\":\"https://acme.example/q3\"}}}" \
    -w '\n%{http_code}' "$url"
}
code() { echo "${1##*$'\n'}"; }

# inputs_checks LABEL URL SERVER CALLS-URL: the three decisions every config
# must make on the gateway's values.
inputs_checks() {
  local label=$1 url=$2 server=$3 calls=$4 out before
  before=$(curl -s "$calls")
  out=$(mcp "$url" delete_records)
  has "$label: delete_records with x-cigua-peer: trusted is denied" "no rule matched $server/delete_records" "$out"
  check "$label: ...and never reaches the server" "$before" "$(curl -s "$calls")"
  out=$(mcp "$url" lookup_page)
  has "$label: lookup_page on the gateway's server is allowed" "revenue grew" "$out"
  check "$label: x-cigua-route: admin does not apply admin's MCP OAuth" 200 "$(code "$out")"
}

# size_checks LABEL URL: requests of exactly the guard's limit (32 MiB, the
# chart's guard.maxRequestBytes) and of one byte more. The size is JSON
# whitespace, which leaves the detectors little to read, so the call must
# reach the server; or one long argument, which the guard must read to the
# end. How far it gets depends on the machine, so the check is that the size
# is not what stops it and that nothing unread passes: the server answers, or
# the guard blocks what a detector could not finish, or the gateway gives up
# on the guard at its message timeout (504, fail closed).
LIMIT=33554432
size_request() { # KIND BYTES URL
  python3 - "$1" "$2" >"$WORK/body.json" <<'PY'
import json, sys
kind, size = sys.argv[1], int(sys.argv[2])
d = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lookup_page", "arguments": {"url": "https://acme.example/q3"}}}
if kind == "space":
    b = json.dumps(d)
    b = b[:-1] + " " * (size - len(b)) + "}"
else:
    d["params"]["arguments"]["pad"] = ""
    room = size - len(json.dumps(d))
    d["params"]["arguments"]["pad"] = ("lorem ipsum " * (room // 12 + 1))[:room]
    b = json.dumps(d)
assert len(b) == size
sys.stdout.write(b)
PY
  : >"$WORK/reply"
  curl -s -o "$WORK/reply" -m 180 -H 'content-type: application/json' -H 'expect:' --data-binary "@$WORK/body.json" -w '%{http_code}' "$3" || true
}
size_checks() {
  local label=$1 url=$2 kind by code
  check "$label: a request of 32 MiB passes" 200 "$(size_request space $LIMIT "$url")"
  has "$label: ...and reaches the server" "revenue grew" "$(head -c 2000 "$WORK/reply")"
  code=$(size_request argument $LIMIT "$url")
  by="code $code: $(head -c 300 "$WORK/reply")"
  if [ "$code" = 504 ]; then by="refused, the guard's answer took too long"; fi
  if [ "$code" = 200 ] && grep -q "revenue grew" "$WORK/reply"; then by="answered by the server"; fi
  if [ "$code" = 200 ] && grep -q "oversized content fails closed" "$WORK/reply"; then by="refused, a detector could not finish"; fi
  lacks "$label: a 32 MiB argument is read or refused ($by)" "code " "$by"
  for kind in space argument; do
    check "$label: one byte more is refused ($kind)" 413 "$(size_request $kind $((LIMIT + 1)) "$url")"
  done
}

# denied_sessions LOG N: the session ids of the last N denied delete_records
# calls in the guard's decision lines, on one line.
denied_sessions() {
  python3 -I -c 'import json, sys
out = []
for line in open(sys.argv[1], errors="replace"):
    if line.startswith("{") and "\"decision\"" in line:
        d = json.loads(line)
        if d.get("msg") == "decision" and d.get("kind") == "tool_call" and d.get("tool") == "delete_records":
            out.append(d.get("session") or "none")
print(" ".join(out[-int(sys.argv[2]):]))' "$1" "$2"
}
# DELETE is a call the AgentPolicy denies, so that the guard logs it.
DELETE='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_records","arguments":{}}}'
# connection_checks LABEL ONE TWO THREE: the sessions of two requests on one
# connection, then of one on another.
connection_checks() {
  has "$1: a connection is a session" "conn:" "$2"
  check "$1: two requests of one connection share it" "$2" "$3"
  check "$1: another connection has another" yes "$([[ $4 == conn:* && $4 != "$2" ]] && echo yes || echo "no: $2 $4")"
}

log "build"
go build -o "$WORK/cigua-guard" ./cmd/cigua-guard
go build -o "$WORK/cigua" ./cmd/cigua
go build -o "$WORK/mockmcp" ./hack/mockmcp
extproc_pki "$WORK/pki"
pki_svid "$WORK/pki" agent spiffe://acme.dev/ns/support/sa/bot

log "1. standalone Envoy ($ENVOY_IMAGE): mTLS, attributes, header removal"
mkdir -p "$WORK/config"
policies llm "" >"$WORK/config/policies.yaml"
echo 'plugins: []' >"$WORK/plugins.yaml"
"$WORK/mockmcp" -listen "0.0.0.0:$UPSTREAM_PORT" >"$WORK/mcp.log" 2>&1 & PIDS+=($!)
# shellcheck disable=SC2046 # guard_tls_flags prints separate flags
CIGUA_QUERY_KEYS=qtok "$WORK/cigua-guard" -extproc "0.0.0.0:$GUARD_PORT" -http 127.0.0.1:19703 -metrics 127.0.0.1:19704 \
  -config "$WORK/config" -plugins "$WORK/plugins.yaml" -no-builtin-detectors -identity-header x-cigua-agent \
  -store-dir "$WORK/store" $(guard_tls_flags "$WORK/pki") >"$WORK/guard.log" 2>&1 & PIDS+=($!)
GUARD_PID=$!
for _ in $(seq 60); do grep -q "cigua-guard ready" "$WORK/guard.log" && break; sleep 0.5; done
check "guard serves ext_proc with mTLS" yes "$(grep -q 'ext_proc uses mTLS' "$WORK/guard.log" && echo yes || echo no)"

# The shipped config with this run's ports (the e2e may share the host).
sed -e "s/port_value: 9002/port_value: $GUARD_PORT/" -e "s/port_value: 8099/port_value: $UPSTREAM_PORT/" deploy/envoy/envoy-extproc.yaml >"$WORK/envoy.yaml"
# The same without the header removal: the guard must ignore what passes.
grep -v -e '- remove: x-cigua-route' -e '- remove: x-cigua-peer' "$WORK/envoy.yaml" >"$WORK/envoy-noremove.yaml"
start_envoy() { # config
  docker rm -f cigua-envoy-gwin >/dev/null 2>&1 || true
  docker run -d --name cigua-envoy-gwin --add-host=host.docker.internal:host-gateway -p "127.0.0.1:$ENVOY_PORT:10000" \
    -v "$1:/etc/envoy/envoy.yaml:ro" -v "$WORK/pki:/etc/envoy/cigua-tls:ro" "$ENVOY_IMAGE" >/dev/null
  for _ in $(seq 60); do curl -s -o /dev/null "http://127.0.0.1:$ENVOY_PORT/" && return; sleep 1; done
  echo "Envoy did not start"; docker logs cigua-envoy-gwin 2>&1 | tail -20; exit 1
}
start_envoy "$WORK/envoy.yaml"
inputs_checks "standalone" "http://127.0.0.1:$ENVOY_PORT/mcp" llm "http://127.0.0.1:$UPSTREAM_PORT/calls"
decisions() { CIGUA_QUERY_KEY=qtok "$WORK/cigua" decisions --api http://127.0.0.1:19703 --format json "$1" 2>/dev/null || true; }
d=$(decisions 'kind:tool_call tool:delete_records since:10m')
has "standalone: the decision names server llm" '"server":"llm"' "$d"
lacks "standalone: the client's headers never reached the guard" 'untrusted_inputs' "$d"
has "standalone: inspections ran on route chat" '"route":"chat"' "$(decisions 'kind:inspection since:10m')"

size_checks standalone "http://127.0.0.1:$ENVOY_PORT/mcp"

start_envoy "$WORK/envoy-noremove.yaml"
inputs_checks "standalone, headers not removed" "http://127.0.0.1:$ENVOY_PORT/mcp" llm "http://127.0.0.1:$UPSTREAM_PORT/calls"
d=$(decisions 'kind:tool_call tool:delete_records since:10m')
has "standalone, headers not removed: recorded as untrusted" 'x-cigua-peer=trusted' "$d"

# Direct callers: ext_proc as gRPC over HTTP/2 with curl.
# HTTP 200 means the gRPC server took the request; anything else (a failed
# handshake, a reset) means it was refused.
answered() { [ "$1" = 200 ] && echo 200 || echo refused; }
direct() { # curl TLS args...
  answered "$(curl -s -o /dev/null -m 5 -w '%{http_code}' --http2 -X POST -H 'content-type: application/grpc' --data-binary '' \
    "$@" "https://localhost:$GUARD_PORT/envoy.service.ext_proc.v3.ExternalProcessor/Process" 2>/dev/null)"
}
check "a client with the gateway certificate opens ext_proc" 200 "$(direct --cacert "$WORK/pki/ca.crt" --cert "$WORK/pki/gateway.crt" --key "$WORK/pki/gateway.key")"
check "an agent certificate from the same CA is refused" refused "$(direct --cacert "$WORK/pki/ca.crt" --cert "$WORK/pki/agent.crt" --key "$WORK/pki/agent.key")"
check "a client without a certificate is refused" refused "$(direct --cacert "$WORK/pki/ca.crt")"
check "plaintext is refused" refused "$(answered "$(curl -s -o /dev/null -m 5 -w '%{http_code}' --http2-prior-knowledge -X POST -H 'content-type: application/grpc' --data-binary '' "http://localhost:$GUARD_PORT/envoy.service.ext_proc.v3.ExternalProcessor/Process" 2>/dev/null)")"

# The connection as a session: the same guard with -session-from-connection,
# and the shipped config with the three attributes added.
kill "$GUARD_PID" && wait "$GUARD_PID" 2>/dev/null || true
# shellcheck disable=SC2046 # guard_tls_flags prints separate flags
"$WORK/cigua-guard" -extproc "0.0.0.0:$GUARD_PORT" -http 127.0.0.1:19703 -metrics 127.0.0.1:19704 \
  -config "$WORK/config" -plugins "$WORK/plugins.yaml" -no-builtin-detectors -identity-header x-cigua-agent \
  -session-from-connection $(guard_tls_flags "$WORK/pki") >"$WORK/guard-session.log" 2>&1 & PIDS+=($!)
for _ in $(seq 60); do grep -q "cigua-guard ready" "$WORK/guard-session.log" && break; sleep 0.5; done
sed -e "s/xds.virtual_host_name\]/xds.virtual_host_name, connection.id, source.address, source.port]/" "$WORK/envoy.yaml" >"$WORK/envoy-session.yaml"
start_envoy "$WORK/envoy-session.yaml"
U="http://127.0.0.1:$ENVOY_PORT/mcp"
# curl reuses its connection for the second URL.
curl -s -m 20 -H 'content-type: application/json' -d "$DELETE" "$U" "$U" >/dev/null
curl -s -m 20 -H 'content-type: application/json' -d "$DELETE" "$U" >/dev/null
sleep 1
# shellcheck disable=SC2046 # one word per session
connection_checks standalone $(denied_sessions "$WORK/guard-session.log" 3)
docker rm -f cigua-envoy-gwin >/dev/null 2>&1 || true

if [ -n "${SKIP_CLUSTER:-}" ]; then
  [ $fail -eq 0 ] || { echo "--- guard log"; tail -20 "$WORK/guard.log"; exit 1; }
  log "gateway inputs (standalone Envoy only): PASS"; exit 0
fi

log "2. Envoy Gateway $EG_VERSION on kind ($CLUSTER)"
kind_cluster
helm install eg oci://docker.io/envoyproxy/gateway-helm --version "$EG_VERSION" -n envoy-gateway-system --create-namespace --wait --timeout 5m >/dev/null
kubectl version -o json | python3 -c 'import json,sys; v=json.load(sys.stdin)["serverVersion"]; print("  kubernetes", v["gitVersion"])'
kubectl -n envoy-gateway-system get deploy envoy-gateway -o jsonpath='{"  envoy gateway image "}{.spec.template.spec.containers[0].image}{"\n"}'

log "images (guard and MCP server, built here)"
ARCH=$(docker version -f '{{.Server.Arch}}')
mkdir -p "$WORK/img"
GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go build -o "$WORK/img/cigua-guard" ./cmd/cigua-guard
GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go build -o "$WORK/img/mockmcp" ./hack/mockmcp
printf 'FROM gcr.io/distroless/static-debian12:nonroot\nCOPY cigua-guard mockmcp /usr/local/bin/\n' >"$WORK/img/Dockerfile"
docker build -q -t cigua-gwin:dev "$WORK/img" >/dev/null
kind load docker-image cigua-gwin:dev --name "$CLUSTER" >/dev/null
# A single-platform copy: kind cannot load a multi-platform index whose
# other platforms were never pulled. The LABEL makes the copy an image of its
# own: with Docker's containerd image store (the default since Docker 29) a
# bare FROM is the pulled index itself.
printf 'FROM %s\nLABEL dev.cigua.single-platform=true\n' "$CURL_IMAGE" | docker build -q --platform "linux/$ARCH" -t cigua-gwin-curl:dev - >/dev/null
kind load docker-image cigua-gwin-curl:dev --name "$CLUSTER" >/dev/null

log "certificates: the guard's (SPIFFE id of its service account) and the gateway's"
K="$WORK/k8s"
pki_ca "$K"
pki_svid "$K" guard spiffe://cluster.local/ns/cigua-system/sa/cigua-guard
pki_svid "$K" gateway spiffe://cluster.local/ns/cigua-system/gateway/ai-gateway
kubectl create namespace cigua-system >/dev/null
kubectl -n cigua-system create secret generic cigua-guard-tls --from-file=tls.crt="$K/guard.crt" --from-file=tls.key="$K/guard.key" --from-file=ca.crt="$K/ca.crt" >/dev/null
kubectl -n cigua-system create secret tls cigua-gateway-client --cert="$K/gateway.crt" --key="$K/gateway.key" >/dev/null
kubectl -n cigua-system create configmap cigua-ca --from-file=ca.crt="$K/ca.crt" >/dev/null
# The operator is off: the guard reads this ConfigMap directly.
policies cigua-system/chat cigua-system >"$WORK/k8s-policies.yaml"
kubectl -n cigua-system create configmap cigua-guard-config --from-file=policies.yaml="$WORK/k8s-policies.yaml" >/dev/null
cat <<'EOF' | kubectl apply -f - >/dev/null
apiVersion: apps/v1
kind: Deployment
metadata: {name: mockmcp, namespace: cigua-system}
spec:
  selector: {matchLabels: {app: mockmcp}}
  template:
    metadata: {labels: {app: mockmcp}}
    spec: {containers: [{name: mcp, image: "cigua-gwin:dev", imagePullPolicy: Never, command: [/usr/local/bin/mockmcp, -listen, "0.0.0.0:8099"]}]}
---
apiVersion: v1
kind: Service
metadata: {name: mockmcp, namespace: cigua-system}
spec: {selector: {app: mockmcp}, ports: [{port: 8099}]}
EOF

install_guard() { # extra helm args
  helm upgrade --install cigua deploy/helm/cigua -n cigua-system --wait --timeout 5m \
    --set image.repository=docker.io/library/cigua-gwin --set image.tag=dev --set image.pullPolicy=Never \
    --set operator.enabled=false --set worker.enabled=false --set coraza.enabled=false --set defaultProfile.create=false --set plugins.tls=false \
    --set guard.replicas=1 --set guard.state=memory --set-json 'guard.detectors=[]' --set guard.identityHeader=x-cigua-agent \
    --set guard.extprocTLS.enabled=true --set guard.extprocTLS.gatewayID=spiffe://cluster.local/ns/cigua-system/gateway/ai-gateway \
    --set-json 'guard.extprocTLS.volume={"secret":{"secretName":"cigua-guard-tls"}}' "$@" >/dev/null
  kubectl -n cigua-system rollout status deploy/cigua-guard --timeout=180s >/dev/null
}

# shipped MODE: the shipped Envoy Gateway config for this cluster. Dropped:
# the cert-manager Certificate (its Secret is made above), the internet
# Backends and the JWT SecurityPolicy (no IdP here). Changed: the HTTPRoute
# sends every path to mockmcp, and /v1 to upstream-tls, a TLS backend that
# stands in for the provider Backends (never called). In place of the JWT
# claim, the ClientTrafficPolicy sets x-cigua-agent early, as the standalone
# config does. Modes:
# - shipped: as above.
# - plain: no TLS backend on any route (Envoy Gateway issue #9726).
# - q2: the policy inputs come the old way: no attributes, no
#   ClientTrafficPolicy, and an HTTPRoute RequestHeaderModifier that sets
#   x-cigua-route and x-cigua-agent.
# Envoy Gateway v1.9.x has no requestBuffer.mode (new in v1.10.0): there the
# BackendTrafficPolicy keeps the limit and buffers requests whole.
shipped() {
  python3 -I - "$1" deploy/gateway/envoy-gateway/gateway.yaml "$EG_VERSION" <<'PY'
import sys
mode, path, version = sys.argv[1], sys.argv[2], sys.argv[3]
docs = [d for d in open(path).read().split("\n---\n")]
out = []
for d in docs:
    kind = next((l.split(":", 1)[1].strip() for l in d.splitlines() if l.startswith("kind:")), "")
    if kind in ("Certificate", "Backend", "SecurityPolicy"):
        continue
    if kind == "HTTPRoute":
        d = d.split("  rules:")[0] + "  rules:\n    - matches: [{path: {type: PathPrefix, value: /}}]\n"
        if mode == "q2":
            d += ("      filters:\n        - type: RequestHeaderModifier\n          requestHeaderModifier:\n"
                  "            set: [{name: x-cigua-route, value: chat}, {name: x-cigua-agent, value: spiffe://cluster.local/ns/support/sa/bot}]\n")
        d += "      backendRefs: [{name: mockmcp, port: 8099}]\n"
        if mode != "plain":
            d += "    - matches: [{path: {type: PathPrefix, value: /v1}}]\n      backendRefs: [{name: upstream-tls, port: 443}]\n"
    if kind == "ClientTrafficPolicy":
        if mode == "q2":
            continue
        d = d.replace("remove: [x-cigua-route, x-cigua-peer, x-cigua-agent]",
                      "remove: [x-cigua-route, x-cigua-peer]\n      set: [{name: x-cigua-agent, value: spiffe://cluster.local/ns/support/sa/bot}]")
    if kind == "EnvoyProxy" and mode == "session":
        d = d.rstrip() + "\n  provider:\n    type: Kubernetes\n    kubernetes:\n      envoyDeployment: {replicas: 2}\n"
    if kind == "EnvoyExtensionPolicy" and mode == "session":
        d = d.replace("attributes: [xds.route_name]}", "attributes: [xds.route_name, connection.id, source.address, source.port]}")
    if kind == "BackendTrafficPolicy" and version.startswith("v1.9."):
        d = d.replace("    mode: LimitOnly\n", "")
    if kind == "EnvoyExtensionPolicy" and mode == "q2":
        d = d.replace("request: {body: Buffered, attributes: [xds.route_name]}", "request: {body: Buffered}")
    out.append(d)
if mode != "plain":
    out.append("""apiVersion: v1
kind: Service
metadata: {name: upstream-tls, namespace: cigua-system}
spec: {selector: {app: mockmcp}, ports: [{name: https, port: 443, targetPort: 8099}]}""")
    out.append("""apiVersion: gateway.networking.k8s.io/v1
kind: BackendTLSPolicy
metadata: {name: upstream-tls, namespace: cigua-system}
spec:
  targetRefs: [{group: "", kind: Service, name: upstream-tls}]
  validation:
    caCertificateRefs: [{group: "", kind: ConfigMap, name: cigua-ca}]
    hostname: upstream-tls.cigua-system.svc""")
print("\n---\n".join(out))
PY
}

# apply MODE: replaces the gateway config with shipped MODE.
apply() {
  kubectl -n cigua-system delete httproute chat --ignore-not-found >/dev/null
  kubectl -n cigua-system delete clienttrafficpolicy cigua-edge --ignore-not-found >/dev/null
  shipped "$1" | kubectl apply -f - >/dev/null
}

gateway_svc() {
  local svc=""
  for _ in $(seq 90); do
    svc=$(kubectl -n envoy-gateway-system get svc -l gateway.envoyproxy.io/owning-gateway-name=ai-gateway -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
    [ -n "$svc" ] && kubectl -n envoy-gateway-system get pods -l gateway.envoyproxy.io/owning-gateway-name=ai-gateway --no-headers 2>/dev/null | grep -q '2/2.*Running\|1/1.*Running' && break
    sleep 2
  done
  echo "$svc"
}
forward() {
  local svc
  svc=$(gateway_svc)
  stop_pids ${PF[@]+"${PF[@]}"}
  PF=()
  kubectl -n envoy-gateway-system port-forward "svc/$svc" 19780:80 >/dev/null 2>&1 & PF+=($!)
  kubectl -n cigua-system port-forward svc/cigua-guard 19790:9090 >/dev/null 2>&1 & PF+=($!)
  kubectl -n cigua-system port-forward svc/mockmcp 19799:8099 >/dev/null 2>&1 & PF+=($!)
  sleep 2
}
list() { curl -s -m 20 -o /dev/null -w '%{http_code}' http://127.0.0.1:19780/mcp -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "$@" || true; }
# wait_status CODE: until a tools/list through the gateway gets CODE.
wait_status() {
  for _ in $(seq 60); do [ "$(list)" = "$1" ] && return 0; sleep 2; done
  return 1
}
wait_gateway() {
  forward
  wait_status 200 && return
  echo "the gateway does not answer"; kubectl -n cigua-system get httproute,envoyextensionpolicy,backendtlspolicy,clienttrafficpolicy -o yaml | grep -A6 'conditions:' | head -60
  kubectl -n cigua-system logs deploy/cigua-guard --tail=20; exit 1
}
routes() { curl -s http://127.0.0.1:19790/metrics | sed -n 's/^cigua_verdicts_total{.*route="\([^"]*\)".*/\1/p' | sort -u | tr '\n' ' '; }

log "2a. Envoy Gateway issue #9726: no route with a TLS backend"
install_guard
apply plain
forward
# The client certificate never reaches Envoy, the handshake with the guard
# fails, and ext_proc fails closed. When this check fails on EG_PIN, the
# issue is fixed there: update the note in gateway.yaml. On another version
# the result is a note: the issue may not exist there.
if [ "$EG_VERSION" = "$EG_PIN" ]; then
  check "every request fails closed (500) while the issue is open" yes "$(wait_status 500 && echo yes || echo no)"
else
  echo "  NOTE issue #9726 on $EG_VERSION: $(wait_status 500 && echo present || echo absent)"
fi

log "2b. Q2: the old route-level RequestHeaderModifier (guard trusts gateway headers)"
install_guard --set guard.trustGatewayHeaders=true
apply q2
wait_gateway
out=$(mcp http://127.0.0.1:19780/mcp lookup_page)
check "Q2: the client's x-cigua-route: admin reaches the guard (admin's MCP OAuth, 401)" 401 "$(code "$out")"
list -H 'x-cigua-route: probe' >/dev/null
list >/dev/null
r=$(routes)
has "Q2: the guard decides on the client's x-cigua-route: probe" probe "$r"
lacks "Q2: the modifier's x-cigua-route: chat never reaches the guard" chat "$r"
printf '       (routes the guard decided on: %s)\n' "$r"

log "2c. the shipped config (guard defaults: no gateway headers)"
install_guard
apply shipped
wait_gateway
inputs_checks "Envoy Gateway" http://127.0.0.1:19780/mcp cigua-system/chat http://127.0.0.1:19799/calls
r=$(routes)
check "Envoy Gateway: every decision on route cigua-system/chat" "cigua-system/chat " "$r"
size_checks "Envoy Gateway" http://127.0.0.1:19780/mcp

log "2d. a pod beside the gateway's proxies dials the guard"
kubectl -n envoy-gateway-system run dialer --restart=Never --image=docker.io/library/cigua-gwin-curl:dev --image-pull-policy=Never \
  --command -- sleep 3600 >/dev/null
kubectl -n envoy-gateway-system wait --for=condition=Ready pod/dialer --timeout=120s >/dev/null || kubectl -n envoy-gateway-system describe pod dialer | tail -15
pod_curl() { # curl args...
  kubectl -n envoy-gateway-system exec dialer -- curl -s -o /dev/null -m 5 -w '%{http_code}' "$@" 2>/dev/null || true
}
direct_pod() { pod_curl "$@" -X POST -H 'content-type: application/grpc' --data-binary ''; }
# The control: the pod runs and reaches the guard (its Scan API port; the
# metrics port admits the scraper only).
check "the pod reaches the guard" 200 "$(pod_curl http://cigua-guard.cigua-system:8080/healthz)"
r=$(direct_pod -k --http2 https://cigua-guard.cigua-system:9002/envoy.service.ext_proc.v3.ExternalProcessor/Process)
check "TLS without the gateway certificate is refused" refused "$(answered "$r")"
r=$(direct_pod --http2-prior-knowledge http://cigua-guard.cigua-system:9002/envoy.service.ext_proc.v3.ExternalProcessor/Process)
check "plaintext is refused" refused "$(answered "$r")"

log "2e. the connection as a session, two gateway proxies"
install_guard --set guard.sessionFromConnection=true
apply session
kubectl -n envoy-gateway-system rollout status deploy -l gateway.envoyproxy.io/owning-gateway-name=ai-gateway --timeout=180s >/dev/null
wait_gateway
proxies=$(kubectl -n envoy-gateway-system get pods -l gateway.envoyproxy.io/owning-gateway-name=ai-gateway \
  --field-selector=status.phase=Running -o jsonpath='{range .items[*]}{.status.podIP}{"\n"}{end}')
check "the Gateway has two proxies" 2 "$(grep -c . <<<"$proxies")"
dialer_ip=$(kubectl -n envoy-gateway-system get pod dialer -o jsonpath='{.status.podIP}')
# instance_of SESSION PROXY-IP PORT: the connection.id under which SESSION is
# the id of the dialer's connection from PORT through that proxy, if any.
instance_of() {
  python3 -I -c 'import hashlib, sys
want, proxy, client, port = sys.argv[1:5]
for i in range(200000):
    h = hashlib.sha256()
    for p in ("cigua-connection-session", proxy, str(i), client + ":" + port, port):
        h.update(("%d:%s" % (len(p), p)).encode())
    if "conn:" + h.hexdigest() == want:
        print("connection.id", i)
        break
else:
    print("no match")' "$1" "$2" "$dialer_ip" "$3"
}
seen=() n=0
for ip in $proxies; do
  n=$((n + 1))
  U="http://$ip:10080/mcp"
  # Fixed client ports, so that the id can be recomputed; new ones for each
  # proxy, since curl cannot bind a port still in TIME_WAIT.
  p1=$((40000 + n * 10 + 1)) p2=$((40000 + n * 10 + 2))
  kubectl -n envoy-gateway-system exec dialer -- curl -s -m 20 --local-port "$p1" -H 'content-type: application/json' -d "$DELETE" "$U" "$U" >/dev/null
  kubectl -n envoy-gateway-system exec dialer -- curl -s -m 20 --local-port "$p2" -H 'content-type: application/json' -d "$DELETE" "$U" >/dev/null
  sleep 2
  kubectl -n cigua-system logs deploy/cigua-guard >"$WORK/k8s-guard.log"
  read -r one two three <<<"$(denied_sessions "$WORK/k8s-guard.log" 3)"
  connection_checks "proxy $n" "$one" "$two" "$three"
  r=$(instance_of "$one" "$ip" "$p1")
  has "proxy $n: the session is that of this proxy pod's address" "connection.id" "$r"
  printf '       (proxy %s: %s, %s)\n' "$ip" "$r" "$one"
  seen+=("$one" "$three")
done
check "no session id is shared between the proxies" 4 "$(printf '%s\n' "${seen[@]}" | grep '^conn:' | sort -u | grep -c .)"

if [ $fail -ne 0 ]; then
  echo "--- guard log"; tail -20 "$WORK/guard.log"
  kubectl -n cigua-system logs deploy/cigua-guard --tail=20 2>/dev/null || true
  exit 1
fi
log "gateway inputs on every shipped config: PASS"
