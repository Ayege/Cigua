#!/usr/bin/env bash
# Does a session stay on one guard replica behind Envoy ext_proc? (B24, B138)
#
# Envoy computes the consistent hash of a side-call cluster from the side
# call's own headers, not the client's (Envoy Gateway issue #10822 for
# ext_authz). This script measures it for ext_proc: a standalone Envoy
# (native binary, ENVOY_BIN), two local guards on separate ports, a mock LLM,
# and 200 requests over 10 sessions (x-cigua-session: s0..s9, 20 each). The
# replica that served each request is read from Envoy's admin /clusters
# (rq_total per ext_proc endpoint, one gRPC stream per request), so no guard
# code is involved. Per configuration, per session: how many distinct
# replicas it reached.
#
#   rr        round robin (control: the counting works, sessions spread)
#   ring      ring_hash, route hash_policy on the client's x-cigua-session
#   maglev    maglev, same hash_policy
#   metadata  ring_hash, hash_policy as above, plus grpc_initial_metadata on
#             the ext_proc service (static values) in a per-route override
#   perroute  one route per session (header match), each with an ExtProcPerRoute
#             override that names the cluster of one guard: static pinning
#
# Exit status 0 when the measurement ran; the verdict per configuration is
# printed (AFFINE or SPREAD). Set EXPECT_AFFINE="perroute" etc. to make a
# different outcome fail. Needs: go, curl, python3, envoy (ENVOY_BIN).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
ENVOY_BIN=${ENVOY_BIN:-$(command -v envoy || echo /opt/homebrew/bin/envoy)}
WORK=$(mktemp -d)
G1=${G1_PORT:-19401}
G2=${G2_PORT:-19402}
UPSTREAM_PORT=${UPSTREAM_PORT:-19499}
ENVOY_PORT=${ENVOY_PORT:-19410}
ADMIN_PORT=${ADMIN_PORT:-19411}
CONFIGS=${CONFIGS:-"rr ring maglev metadata perroute"}
SESSIONS=10
PER_SESSION=20
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT
log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }

log "envoy: $("$ENVOY_BIN" --version | grep -o '[0-9.]*/Distribution' | head -1)"
go build -o "$WORK/cigua-guard" ./cmd/cigua-guard
go build -o "$WORK/mockllm" ./hack/mockllm
mkdir -p "$WORK/config"
cp examples/guard/config/profiles.yaml "$WORK/config/"
echo 'plugins: []' >"$WORK/plugins.yaml"
"$WORK/mockllm" -listen "127.0.0.1:$UPSTREAM_PORT" >"$WORK/llm.log" 2>&1 & PIDS+=($!)
i=1
for port in "$G1" "$G2"; do
  "$WORK/cigua-guard" -extproc "127.0.0.1:$port" -http "127.0.0.1:$((port + 100))" -metrics "127.0.0.1:$((port + 200))" \
    -config "$WORK/config" -plugins "$WORK/plugins.yaml" -no-builtin-detectors >"$WORK/guard$i.log" 2>&1 & PIDS+=($!)
  i=$((i + 1))
done
for n in 1 2; do for _ in $(seq 60); do grep -q "cigua-guard ready" "$WORK/guard$n.log" && break; sleep 0.5; done; done

# envoy_config NAME: write $WORK/envoy.yaml for one configuration.
envoy_config() {
  python3 - "$1" "$WORK/envoy.yaml" "$G1" "$G2" "$UPSTREAM_PORT" "$ENVOY_PORT" "$ADMIN_PORT" "$SESSIONS" <<'PY'
import sys
name, out, g1, g2, up, port, admin, n = sys.argv[1:]
n = int(n)
policy = {"rr": "ROUND_ROBIN", "ring": "RING_HASH", "maglev": "MAGLEV", "metadata": "RING_HASH", "perroute": "ROUND_ROBIN"}[name]
hash_policy = "" if name in ("rr", "perroute") else "                hash_policy: [{header: {header_name: x-cigua-session}}]\n"
def ep(p): return "{endpoint: {address: {socket_address: {address: 127.0.0.1, port_value: %s}}}}" % p
def svc(cluster, meta=False):
    m = "\n                      initial_metadata: [{key: x-cigua-session, value: pinned}]" if meta else ""
    return f"envoy_grpc: {{cluster_name: {cluster}}}{m}"
routes = ""
per_filter = ""
if name == "perroute":
    for s in range(n):
        c = "cigua1" if s % 2 == 0 else "cigua2"
        routes += f"""
            - match: {{prefix: "/", headers: [{{name: x-cigua-session, string_match: {{exact: s{s}}}}}]}}
              route: {{cluster: llm}}
              typed_per_filter_config:
                envoy.filters.http.ext_proc:
                  "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute
                  overrides: {{grpc_service: {{envoy_grpc: {{cluster_name: {c}}}}}}}"""
    routes += "\n            - {match: {prefix: \"/\"}, route: {cluster: llm}}"
elif name == "metadata":
    routes = f"""
            - match: {{prefix: "/"}}
              route:
                cluster: llm
{hash_policy}              typed_per_filter_config:
                envoy.filters.http.ext_proc:
                  "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute
                  overrides: {{grpc_service: {{envoy_grpc: {{cluster_name: cigua}}, initial_metadata: [{{key: x-cigua-session, value: pinned}}]}}}}"""
else:
    routes = f"""
            - match: {{prefix: "/"}}
              route:
                cluster: llm
{hash_policy}"""
routes = routes.replace("\n", "\n" + " " * 14)
def cluster(cname, policy, eps):
    return f"""
    - name: {cname}
      type: STATIC
      lb_policy: {policy}
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config: {{http2_protocol_options: {{}}}}
      load_assignment:
        cluster_name: {cname}
        endpoints: [{{lb_endpoints: [{", ".join(ep(p) for p in eps)}]}}]"""
clusters = cluster("cigua", policy, [g1, g2])
if name == "perroute":
    clusters += cluster("cigua1", "ROUND_ROBIN", [g1]) + cluster("cigua2", "ROUND_ROBIN", [g2])
open(out, "w").write(f"""admin: {{address: {{socket_address: {{address: 127.0.0.1, port_value: {admin}}}}}}}
static_resources:
  listeners:
    - name: llm
      address: {{socket_address: {{address: 127.0.0.1, port_value: {port}}}}}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: llm
                route_config:
                  virtual_hosts:
                    - name: llm
                      domains: ["*"]
                      routes:{routes}
                http_filters:
                  - name: envoy.filters.http.ext_proc
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
                      grpc_service: {{envoy_grpc: {{cluster_name: cigua}}, timeout: 30s}}
                      failure_mode_allow: false
                      message_timeout: 30s
                      request_attributes: [xds.route_name, xds.cluster_name]
                      processing_mode: {{request_header_mode: SEND, request_body_mode: BUFFERED, response_header_mode: SEND, response_body_mode: BUFFERED}}
                  - name: envoy.filters.http.router
                    typed_config: {{"@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}}
  clusters:
    - name: llm
      type: STATIC
      load_assignment:
        cluster_name: llm
        endpoints: [{{lb_endpoints: [{ep(up)}]}}]{clusters}
""")
PY
}

body='{"model":"gpt-demo","messages":[{"role":"user","content":"hello"}]}'
for cfg in $CONFIGS; do
  log "configuration: $cfg"
  envoy_config "$cfg"
  "$ENVOY_BIN" --mode validate -c "$WORK/envoy.yaml" >"$WORK/validate.log" 2>&1 || { cat "$WORK/validate.log"; exit 1; }
  "$ENVOY_BIN" -c "$WORK/envoy.yaml" --disable-hot-restart -l warning >"$WORK/envoy.log" 2>&1 & EP=$!
  PIDS+=("$EP")
  for _ in $(seq 60); do curl -s -o /dev/null "http://127.0.0.1:$ADMIN_PORT/ready" && break; sleep 0.5; done
  python3 - "$ENVOY_PORT" "$ADMIN_PORT" "$G1" "$G2" "$SESSIONS" "$PER_SESSION" "$cfg" "${EXPECT_AFFINE:-}" "$body" <<'PY' | tee -a "$WORK/results.txt"
import sys, json, re, urllib.request
port, admin, g1, g2, n, per, cfg, expect, body = sys.argv[1:]
n, per = int(n), int(per)
def counts():
    t = urllib.request.urlopen(f"http://127.0.0.1:{admin}/clusters").read().decode()
    c = {}
    for l in t.splitlines():
        m = re.match(r"cigua[12]?::127\.0\.0\.1:(\d+)::rq_total::(\d+)", l)
        if m: c[m.group(1)] = c.get(m.group(1), 0) + int(m.group(2))
    return [c.get(g1, 0), c.get(g2, 0)]
seen = {s: set() for s in range(n)}
ok = 0
prev = counts()
# Interleave the sessions so a replica cannot look affine by being busy in turn.
for i in range(per):
    for s in range(n):
        req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/chat/completions", data=body.encode(),
                                     headers={"content-type": "application/json", "x-cigua-session": f"s{s}"})
        try:
            if urllib.request.urlopen(req, timeout=30).status == 200: ok += 1
        except Exception: pass
        cur = counts()
        for k in range(2):
            if cur[k] > prev[k]: seen[s].add(k + 1)
        prev = cur
tot = n * per
print(f"{cfg}: {ok}/{tot} requests answered 200; replica totals g1={prev[0]} g2={prev[1]}")
multi = 0
for s in range(n):
    r = sorted(seen[s])
    multi += len(r) > 1
    print(f"  s{s}: {len(r)} replica(s) {r}")
verdict = "AFFINE" if multi == 0 and ok == tot and sum(prev) == tot else "SPREAD"
print(f"  => {cfg}: {verdict} ({multi} of {n} sessions reached more than one replica)")
PY
  kill "$EP" 2>/dev/null || true
  wait "$EP" 2>/dev/null || true
  PIDS=("${PIDS[@]/$EP}")
done
log "summary"
grep '=>' "$WORK/results.txt"
for c in ${EXPECT_AFFINE:-}; do
  grep -q "=> $c: AFFINE" "$WORK/results.txt" || { echo "FAIL: $c expected AFFINE"; exit 1; }
done
