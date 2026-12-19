#!/usr/bin/env bash
set -euo pipefail

# Generates a local Certificate Authority (CA) and SAN-enabled leaf
# certificates for ShardVault mutual TLS (coordinator, node-1..3,
# localhost, and 127.0.0.1).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CERT_DIR="${1:-${REPO_ROOT}/deploy/certs}"
DAYS="${CERT_DAYS:-365}"

mkdir -p "${CERT_DIR}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

# 1. Generate local Root CA key and self-signed certificate.
CA_KEY="${CERT_DIR}/ca.key"
CA_CERT="${CERT_DIR}/ca.crt"
CA_EXT="${TMP_DIR}/ca.ext"

cat > "${CA_EXT}" <<EOF
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EOF

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "${CA_KEY}"
openssl req -new -key "${CA_KEY}" -subj "/CN=ShardVault Local CA" -out "${TMP_DIR}/ca.csr"
openssl x509 -req \
  -in "${TMP_DIR}/ca.csr" \
  -signkey "${CA_KEY}" \
  -days "${DAYS}" \
  -sha256 \
  -extfile "${CA_EXT}" \
  -out "${CA_CERT}"

chmod 600 "${CA_KEY}"
chmod 644 "${CA_CERT}"

# 2. Issue mTLS leaf certificates with Subject Alternative Names (SANs).
NAMES=("coordinator" "node-1" "node-2" "node-3")

for NAME in "${NAMES[@]}"; do
  KEY="${CERT_DIR}/${NAME}.key"
  CERT="${CERT_DIR}/${NAME}.crt"
  CSR="${TMP_DIR}/${NAME}.csr"
  EXT="${TMP_DIR}/${NAME}.ext"

  cat > "${EXT}" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=DNS:${NAME},DNS:localhost,IP:127.0.0.1
EOF

  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "${KEY}"
  openssl req -new -key "${KEY}" -subj "/CN=${NAME}" -out "${CSR}"
  openssl x509 -req \
    -in "${CSR}" \
    -CA "${CA_CERT}" \
    -CAkey "${CA_KEY}" \
    -CAcreateserial \
    -CAserial "${TMP_DIR}/ca.srl" \
    -days "${DAYS}" \
    -sha256 \
    -extfile "${EXT}" \
    -out "${CERT}"

  # Leaf keys are read-only bind-mounted into non-root Alpine containers (USER shardvault).
  # In production, inject keys via a secrets manager or UID-matched volume instead of 0644.
  chmod 644 "${KEY}"
  chmod 644 "${CERT}"
done

echo "Generated ShardVault CA and SAN certificates in ${CERT_DIR}"
