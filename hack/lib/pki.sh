# Shared helpers for scripts that need a throwaway SPIFFE-style PKI: the
# guard's ext_proc mTLS (ADR-0042) and the credential broker. Source it; it
# defines functions and the two ids only. Needs openssl.

# The ids the shipped standalone Envoy config uses (deploy/envoy/
# envoy-extproc.yaml): Envoy accepts only GUARD_ID from the guard, and the
# guard accepts only GATEWAY_ID (-gateway-id) from Envoy.
GUARD_ID=spiffe://acme.dev/cigua/guard
GATEWAY_ID=spiffe://acme.dev/gateway/envoy

# pki_ca DIR makes DIR/ca.crt and DIR/ca.key, valid for one day.
pki_ca() {
  mkdir -p "$1"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=e2e-ca \
    -keyout "$1/ca.key" -out "$1/ca.crt" 2>/dev/null
}

# pki_cert DIR NAME SANS [CA-DIR] issues DIR/NAME.crt and DIR/NAME.key with
# the subject alternative names SANS (openssl syntax: DNS:host,URI:id),
# signed by the CA in CA-DIR (default DIR). The key is world-readable: the
# container that reads it may run as another user, and DIR is a temporary
# directory.
pki_cert() {
  local ca=${4:-$1}
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" -keyout "$1/$2.key" -out "$1/$2.csr" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth,clientAuth\n' "$3" >"$1/$2.ext"
  openssl x509 -req -in "$1/$2.csr" -CA "$ca/ca.crt" -CAkey "$ca/ca.key" -CAcreateserial -days 1 -extfile "$1/$2.ext" -out "$1/$2.crt" 2>/dev/null
  chmod 644 "$1/$2.key"
}

# pki_svid DIR NAME SPIFFE-ID [CA-DIR]: pki_cert with the SPIFFE id as URI SAN
# and localhost.
pki_svid() { pki_cert "$1" "$2" "URI:$3,DNS:localhost" "${4:-$1}"; }

# extproc_pki DIR makes the CA, the guard's certificate (GUARD_ID) and the
# gateway's (GATEWAY_ID) the shipped standalone Envoy config reads: mount DIR
# at /etc/envoy/cigua-tls.
extproc_pki() {
  pki_ca "$1"
  pki_svid "$1" guard "$GUARD_ID"
  pki_svid "$1" gateway "$GATEWAY_ID"
}

# guard_tls_flags DIR prints the cigua-guard flags that serve ext_proc with
# mTLS from extproc_pki DIR.
guard_tls_flags() {
  echo "-gateway-id $GATEWAY_ID -svid-cert $1/guard.crt -svid-key $1/guard.key -svid-bundle $1/ca.crt"
}
