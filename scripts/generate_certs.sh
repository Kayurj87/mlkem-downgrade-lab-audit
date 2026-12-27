#!/usr/bin/env bash
set -euo pipefail

# Generates ephemeral self-signed certs for the isolated local Docker sandbox only.
# Never use these certificates in production.

CERT_DIR="$(cd "$(dirname "$0")/.." && pwd)/certs"
mkdir -p "$CERT_DIR"

echo "[*] Generating ephemeral sandbox CA and server certificates in $CERT_DIR ..."

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$CERT_DIR/ca.key" \
  -out "$CERT_DIR/ca.pem" \
  -days 7 \
  -subj "/CN=PQC-Lab-Ephemeral-CA" 2>/dev/null

openssl req -newkey rsa:2048 -nodes \
  -keyout "$CERT_DIR/server.key" \
  -out "$CERT_DIR/server.csr" \
  -subj "/CN=localhost" 2>/dev/null

cat > "$CERT_DIR/ext.cnf" <<'EOF'
subjectAltName=DNS:localhost,DNS:upstream,DNS:nginx-hop,DNS:haproxy-hop,DNS:envoy-hop,IP:127.0.0.1
EOF

openssl x509 -req \
  -in "$CERT_DIR/server.csr" \
  -CA "$CERT_DIR/ca.pem" \
  -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial \
  -out "$CERT_DIR/server.pem" \
  -days 7 \
  -extfile "$CERT_DIR/ext.cnf" 2>/dev/null

# Combined PEM for HAProxy
cat "$CERT_DIR/server.pem" "$CERT_DIR/server.key" > "$CERT_DIR/haproxy.pem"

rm -f "$CERT_DIR/server.csr" "$CERT_DIR/ext.cnf" "$CERT_DIR/ca.srl"
chmod 644 "$CERT_DIR/server.pem" "$CERT_DIR/server.key" "$CERT_DIR/ca.pem" "$CERT_DIR/haproxy.pem"

echo "[+] Done. Generated: ca.pem, server.pem, server.key, haproxy.pem (valid 7 days)."
