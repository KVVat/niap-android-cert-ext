#!/bin/bash
# Generates the base 3-tier CRL PKI via gen_pki.sh and adds extra certificate
# variants required for verifying the OS-level <security-profile name="android-strict-cert"/>
# profile on a patched Android device.
#
# Usage:
#   gen_os_pki.sh [out_dir]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${1:-$SCRIPT_DIR/out/pki}"
CRL_PORT="${CRL_PORT:-9470}"

DEFAULT_OPENSSL="/opt/homebrew/bin/openssl"
if [ -n "${OPENSSL:-}" ]; then
  O="$OPENSSL"
elif [ -x "$DEFAULT_OPENSSL" ]; then
  O="$DEFAULT_OPENSSL"
else
  O="openssl"
fi

CRL_PORT="$CRL_PORT" OPENSSL="$O" "$SCRIPT_DIR/gen_pki.sh" "$OUT_DIR"

CRL_PKI="$OUT_DIR/crl"
OS_PKI="$OUT_DIR/os"
mkdir -p "$OS_PKI"

(
  cd "$OS_PKI"

  # 1. SHA-256-signed intermediate CA + compliant leaf under it
  "$O" ecparam -name secp384r1 -genkey -noout -out inter-sha256.key
  "$O" req -new -key inter-sha256.key -subj "/CN=OS Test SHA-256 Intermediate CA" -out inter-sha256.csr
  cat > inter-sha256.ext <<EOF
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
crlDistributionPoints=URI:http://localhost:${CRL_PORT}/root.crl
EOF
  "$O" x509 -req -in inter-sha256.csr -CA "$CRL_PKI/root.crt" -CAkey "$CRL_PKI/root.key" -CAcreateserial \
    -sha256 -days 365 -extfile inter-sha256.ext -out inter-sha256.crt

  "$O" ecparam -name secp384r1 -genkey -noout -out leaf-sha256-inter.key
  "$O" req -new -key leaf-sha256-inter.key -subj "/CN=localhost" -out leaf-sha256-inter.csr
  cat > leaf-std.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:localhost,IP:127.0.0.1
crlDistributionPoints=URI:http://localhost:${CRL_PORT}/inter.crl
EOF
  "$O" x509 -req -in leaf-sha256-inter.csr -CA inter-sha256.crt -CAkey inter-sha256.key -CAcreateserial \
    -sha384 -days 365 -extfile leaf-std.ext -out leaf-sha256-inter.crt

  # 2. RSA-2048 leaf under compliant inter.crt
  "$O" genrsa -out leaf-rsa2048.key 2048 2>/dev/null
  "$O" req -new -key leaf-rsa2048.key -subj "/CN=localhost" -out leaf-rsa2048.csr
  "$O" x509 -req -in leaf-rsa2048.csr -CA "$CRL_PKI/inter.crt" -CAkey "$CRL_PKI/inter.key" -CAcreateserial \
    -sha384 -days 365 -extfile leaf-std.ext -out leaf-rsa2048.crt

  # 3. Missing AKID leaf
  "$O" ecparam -name secp384r1 -genkey -noout -out leaf-no-akid.key
  "$O" req -new -key leaf-no-akid.key -subj "/CN=localhost" -out leaf-no-akid.csr
  cat > leaf-no-akid.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
subjectAltName=DNS:localhost,IP:127.0.0.1
crlDistributionPoints=URI:http://localhost:${CRL_PORT}/inter.crl
EOF
  "$O" x509 -req -in leaf-no-akid.csr -CA "$CRL_PKI/inter.crt" -CAkey "$CRL_PKI/inter.key" -CAcreateserial \
    -sha384 -days 365 -extfile leaf-no-akid.ext -out leaf-no-akid.crt

  # 4. Missing SKID leaf
  "$O" ecparam -name secp384r1 -genkey -noout -out leaf-no-skid.key
  "$O" req -new -key leaf-no-skid.key -subj "/CN=localhost" -out leaf-no-skid.csr
  cat > leaf-no-skid.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
authorityKeyIdentifier=keyid
subjectAltName=DNS:localhost,IP:127.0.0.1
crlDistributionPoints=URI:http://localhost:${CRL_PORT}/inter.crl
EOF
  "$O" x509 -req -in leaf-no-skid.csr -CA "$CRL_PKI/inter.crt" -CAkey "$CRL_PKI/inter.key" -CAcreateserial \
    -sha384 -days 365 -extfile leaf-no-skid.ext -out leaf-no-skid.crt

  # 5. Missing KeyUsage leaf
  "$O" ecparam -name secp384r1 -genkey -noout -out leaf-no-ku.key
  "$O" req -new -key leaf-no-ku.key -subj "/CN=localhost" -out leaf-no-ku.csr
  cat > leaf-no-ku.ext <<EOF
basicConstraints=critical,CA:FALSE
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:localhost,IP:127.0.0.1
crlDistributionPoints=URI:http://localhost:${CRL_PORT}/inter.crl
EOF
  "$O" x509 -req -in leaf-no-ku.csr -CA "$CRL_PKI/inter.crt" -CAkey "$CRL_PKI/inter.key" -CAcreateserial \
    -sha384 -days 365 -extfile leaf-no-ku.ext -out leaf-no-ku.crt

  # 6. Prohibited TLD wildcard (*.com) in SAN alongside localhost
  "$O" ecparam -name secp384r1 -genkey -noout -out leaf-wildcard.key
  "$O" req -new -key leaf-wildcard.key -subj "/CN=localhost" -out leaf-wildcard.csr
  cat > leaf-wildcard.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:localhost,DNS:*.com,IP:127.0.0.1
crlDistributionPoints=URI:http://localhost:${CRL_PORT}/inter.crl
EOF
  "$O" x509 -req -in leaf-wildcard.csr -CA "$CRL_PKI/inter.crt" -CAkey "$CRL_PKI/inter.key" -CAcreateserial \
    -sha384 -days 365 -extfile leaf-wildcard.ext -out leaf-wildcard.crt

  # 7. Undeclared CRL domain (CDP host not in strict-browser-app <crl-domains>)
  "$O" ecparam -name secp384r1 -genkey -noout -out leaf-undeclared-crl.key
  "$O" req -new -key leaf-undeclared-crl.key -subj "/CN=localhost" -out leaf-undeclared-crl.csr
  cat > leaf-undeclared-crl.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:localhost,IP:127.0.0.1
crlDistributionPoints=URI:http://undeclared.crl.invalid:${CRL_PORT}/inter.crl
EOF
  "$O" x509 -req -in leaf-undeclared-crl.csr -CA "$CRL_PKI/inter.crt" -CAkey "$CRL_PKI/inter.key" -CAcreateserial \
    -sha384 -days 365 -extfile leaf-undeclared-crl.ext -out leaf-undeclared-crl.crt
)

echo "OS-level extra PKI generated in $OS_PKI"
