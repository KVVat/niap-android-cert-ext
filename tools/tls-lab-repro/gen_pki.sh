#!/bin/bash
# Generates a NIAP-profile-compliant test PKI (P-384 / ecdsa-with-SHA384),
# stapled OCSP responses (good, revoked, badsigner, corrupt, sha256), and a
# client CA + client leaf PKCS#12 bundle for mutual TLS (mTLS) tests.
#
# Usage:
#   gen_pki.sh [outdir]
#
# Environment variables:
#   OPENSSL    Path to OpenSSL binary (default: /opt/homebrew/bin/openssl if present, else openssl)
#   OCSP_DAYS  OCSP response validity in days (default: 30)
#   P12_PASS   Password for client.p12 (default: changeit)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEFAULT_OPENSSL="/opt/homebrew/bin/openssl"
if [ -n "${OPENSSL:-}" ]; then
  O="$OPENSSL"
elif [ -x "$DEFAULT_OPENSSL" ]; then
  O="$DEFAULT_OPENSSL"
else
  O="openssl"
fi

if ! command -v "$O" >/dev/null 2>&1; then
  echo "ERROR: OpenSSL binary not found: $O" >&2
  exit 1
fi

OCSP_DAYS="${OCSP_DAYS:-30}"
P12_PASS="${P12_PASS:-changeit}"
OUT_DIR="${1:-$SCRIPT_DIR/out/pki}"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
cd "$OUT_DIR"

b64_single_line() {
  base64 < "$1" | tr -d '\r\n' > "$2"
}

# --- 1. Server Root CA (EC P-384, ecdsa-with-SHA384) ---
"$O" ecparam -name secp384r1 -genkey -noout -out ca.key
"$O" req -x509 -new -key ca.key -sha384 -days 3650 \
  -subj "/CN=NIAP Lab Repro Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out ca.crt
"$O" x509 -in ca.crt -outform DER -out ca.der

# --- 2. Server Leaf (NIAP-compliant: P-384, SHA-384, AKID/SKID, KU digitalSignature, EKU serverAuth, CA:FALSE) ---
"$O" ecparam -name secp384r1 -genkey -noout -out server.key
"$O" req -new -key server.key -subj "/CN=localhost" -out server.csr
cat > server.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:localhost,IP:127.0.0.1
authorityInfoAccess=OCSP;URI:http://127.0.0.1:8888
EOF
"$O" x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -sha384 -days 365 -extfile server.ext -out server.crt

# --- 3. Unauthorized OCSP Signer (for badsigner test) ---
"$O" ecparam -name secp384r1 -genkey -noout -out rogue.key
"$O" req -x509 -new -key rogue.key -sha384 -days 3650 \
  -subj "/CN=Rogue OCSP Signer" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=OCSPSigning" \
  -addext "subjectKeyIdentifier=hash" \
  -out rogue.crt

# --- 4. OCSP Responder Index Databases ---
SERVER_SERIAL="$("$O" x509 -in server.crt -noout -serial | cut -d= -f2)"
REV_DATE="$(date -u +%y%m%d%H%M%SZ)"
printf "V\t301231235959Z\t\t%s\tunknown\t/CN=localhost\n" "$SERVER_SERIAL" > index-good.txt
printf "R\t301231235959Z\t%s\t%s\tunknown\t/CN=localhost\n" "$REV_DATE" "$SERVER_SERIAL" > index-revoked.txt

# --- 5. Stapled OCSP Responses ---
"$O" ocsp -issuer ca.crt -cert server.crt -no_nonce -reqout req.der

# good: CA-signed with ecdsa-with-SHA384
"$O" ocsp -reqin req.der -index index-good.txt -CA ca.crt \
  -rsigner ca.crt -rkey ca.key -rmd sha384 -ndays "$OCSP_DAYS" \
  -respout good.der

# revoked: CA-signed with ecdsa-with-SHA384, status=revoked
"$O" ocsp -reqin req.der -index index-revoked.txt -CA ca.crt \
  -rsigner ca.crt -rkey ca.key -rmd sha384 -ndays "$OCSP_DAYS" \
  -respout revoked.der

# badsigner: status=good, signed by unauthorized rogue key
"$O" ocsp -reqin req.der -index index-good.txt -CA ca.crt \
  -rsigner rogue.crt -rkey rogue.key -rmd sha384 -ndays "$OCSP_DAYS" \
  -respout badsigner.der

# good-sha256: CA-signed with ecdsa-with-SHA256 (outside approved SHA-384 OCSP algorithm)
"$O" ocsp -reqin req.der -index index-good.txt -CA ca.crt \
  -rsigner ca.crt -rkey ca.key -rmd sha256 -ndays "$OCSP_DAYS" \
  -respout good-sha256.der

# corrupt: CA-signed good response (no embedded certs) with last signature byte flipped
"$O" ocsp -reqin req.der -index index-good.txt -CA ca.crt \
  -rsigner ca.crt -rkey ca.key -rmd sha384 -ndays "$OCSP_DAYS" \
  -resp_no_certs -respout good-nocerts.der
python3 - <<'PYEOF'
with open('good-nocerts.der', 'rb') as f:
    data = bytearray(f.read())
data[-1] ^= 0x01
with open('corrupt.der', 'wb') as f:
    f.write(bytes(data))
PYEOF

# --- 6. Client CA + Client Leaf (mTLS) ---
"$O" ecparam -name secp384r1 -genkey -noout -out client-ca.key
"$O" req -x509 -new -key client-ca.key -sha384 -days 3650 \
  -subj "/CN=NIAP Lab Repro Client CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out client-ca.crt
"$O" x509 -in client-ca.crt -outform DER -out client-ca.der

"$O" ecparam -name secp384r1 -genkey -noout -out client.key
"$O" req -new -key client.key -subj "/CN=niap-test-client" -out client.csr
cat > client.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
"$O" x509 -req -in client.csr -CA client-ca.crt -CAkey client-ca.key -CAcreateserial \
  -sha384 -days 365 -extfile client.ext -out client.crt

"$O" pkcs12 -export \
  -inkey client.key \
  -in client.crt \
  -certfile client-ca.crt \
  -name "niap-test-client" \
  -passout "pass:$P12_PASS" \
  -out client.p12

# --- 7. Base64 Encodings for Intent Extras ---
b64_single_line ca.der ca.b64
b64_single_line client-ca.der client-ca.b64
b64_single_line client.p12 client.p12.b64

# --- 8. 3-Tier CRL Test PKI (root -> intermediate -> leaf, HTTP CDP on localhost:$CRL_PORT) ---
CRL_PORT="${CRL_PORT:-9470}"
CRL_DIR="$OUT_DIR/crl"
mkdir -p "$CRL_DIR"
(
  cd "$CRL_DIR"

  make_ca_conf() {
    local conf="$1"
    local cert="$2"
    local key="$3"
    local db="$4"
    local crlnum="$5"
    cat > "$conf" <<EOF
[ca]
default_ca = CA_default

[CA_default]
database = $db
crlnumber = $crlnum
certificate = $cert
private_key = $key
default_md = sha384
default_crl_days = $OCSP_DAYS
crl_extensions = crl_ext_std

[crl_ext_std]
authorityKeyIdentifier = keyid:always
EOF
  }

  gencrl_der() {
    local conf="$1"
    local out="$2"
    shift 2
    "$O" ca -config "$conf" -gencrl "$@" -out "$out.pem"
    "$O" crl -in "$out.pem" -outform DER -out "$out"
  }

  # 8a. CRL Root CA (P-384, SHA-384, keyCertSign + cRLSign)
  "$O" ecparam -name secp384r1 -genkey -noout -out root.key
  "$O" req -x509 -new -key root.key -sha384 -days 3650 \
    -subj "/CN=NIAP Lab CRL Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -out root.crt
  "$O" x509 -in root.crt -outform DER -out root.der
  b64_single_line root.der root.b64

  # 8b. CRL Intermediate CA (with cRLSign, CDP on localhost:$CRL_PORT/root.crl)
  "$O" ecparam -name secp384r1 -genkey -noout -out inter.key
  "$O" req -new -key inter.key -subj "/CN=NIAP Lab CRL Intermediate CA" -out inter.csr
  cat > inter.ext <<EOF
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
crlDistributionPoints=URI:http://localhost:${CRL_PORT}/root.crl
EOF
  "$O" x509 -req -in inter.csr -CA root.crt -CAkey root.key -CAcreateserial \
    -sha384 -days 365 -extfile inter.ext -out inter.crt

  # 8c. CRL Intermediate CA WITHOUT cRLSign (MDFPP 3.3 FIA_X509_EXT.1 Test 63)
  "$O" ecparam -name secp384r1 -genkey -noout -out inter-nocrl.key
  "$O" req -new -key inter-nocrl.key -subj "/CN=NIAP Lab No-cRLSign Intermediate CA" -out inter-nocrl.csr
  cat > inter-nocrl.ext <<EOF
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
crlDistributionPoints=URI:http://localhost:${CRL_PORT}/root.crl
EOF
  "$O" x509 -req -in inter-nocrl.csr -CA root.crt -CAkey root.key -CAcreateserial \
    -sha384 -days 365 -extfile inter-nocrl.ext -out inter-nocrl.crt

  # 8d. Leaf issued by inter.crt (CDP on localhost:$CRL_PORT/inter.crl)
  "$O" ecparam -name secp384r1 -genkey -noout -out leaf.key
  "$O" req -new -key leaf.key -subj "/CN=localhost" -out leaf.csr
  cat > leaf.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:localhost,IP:127.0.0.1
crlDistributionPoints=URI:http://localhost:${CRL_PORT}/inter.crl
EOF
  "$O" x509 -req -in leaf.csr -CA inter.crt -CAkey inter.key -CAcreateserial \
    -sha384 -days 365 -extfile leaf.ext -out leaf.crt

  # 8e. Leaf issued by inter-nocrl.crt
  "$O" ecparam -name secp384r1 -genkey -noout -out leaf-nocrl.key
  "$O" req -new -key leaf-nocrl.key -subj "/CN=localhost" -out leaf-nocrl.csr
  cat > leaf-nocrl.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:localhost,IP:127.0.0.1
crlDistributionPoints=URI:http://localhost:${CRL_PORT}/inter.crl
EOF
  "$O" x509 -req -in leaf-nocrl.csr -CA inter-nocrl.crt -CAkey inter-nocrl.key -CAcreateserial \
    -sha384 -days 365 -extfile leaf-nocrl.ext -out leaf-nocrl.crt

  # 8f. Root CRLs (good + intermediate revoked)
  INTER_SERIAL="$("$O" x509 -in inter.crt -noout -serial | cut -d= -f2)"
  : > root-db-good.txt
  printf "R\t301231235959Z\t%s,cACompromise\t%s\tunknown\t/CN=NIAP Lab CRL Intermediate CA\n" \
    "$REV_DATE" "$INTER_SERIAL" > root-db-revoked.txt
  echo "01" > root-crlnum-1.txt
  echo "02" > root-crlnum-2.txt

  make_ca_conf root-good.cnf root.crt root.key root-db-good.txt root-crlnum-1.txt
  gencrl_der root-good.cnf root-good.crl

  make_ca_conf root-revoked.cnf root.crt root.key root-db-revoked.txt root-crlnum-2.txt
  gencrl_der root-revoked.cnf root-inter-revoked.crl

  # 8g. Intermediate CRLs (good, leaf revoked, expired, SHA-256)
  LEAF_SERIAL="$("$O" x509 -in leaf.crt -noout -serial | cut -d= -f2)"
  : > inter-db-good.txt
  printf "R\t301231235959Z\t%s,keyCompromise\t%s\tunknown\t/CN=localhost\n" \
    "$REV_DATE" "$LEAF_SERIAL" > inter-db-revoked.txt
  echo "01" > inter-crlnum-1.txt
  echo "02" > inter-crlnum-2.txt
  echo "03" > inter-crlnum-3.txt
  echo "04" > inter-crlnum-4.txt

  make_ca_conf inter-good.cnf inter.crt inter.key inter-db-good.txt inter-crlnum-1.txt
  gencrl_der inter-good.cnf inter-good.crl

  make_ca_conf inter-revoked.cnf inter.crt inter.key inter-db-revoked.txt inter-crlnum-2.txt
  gencrl_der inter-revoked.cnf inter-leaf-revoked.crl

  make_ca_conf inter-sha256.cnf inter.crt inter.key inter-db-good.txt inter-crlnum-3.txt
  gencrl_der inter-sha256.cnf inter-sha256.crl -md sha256

  make_ca_conf inter-expired.cnf inter.crt inter.key inter-db-good.txt inter-crlnum-4.txt
  gencrl_der inter-expired.cnf inter-expired.crl -crlsec 1
  sleep 2

  # 8h. CRL signed by inter-nocrl.crt (missing cRLSign)
  : > nocrl-db.txt
  echo "01" > nocrl-crlnum.txt
  make_ca_conf nocrl.cnf inter-nocrl.crt inter-nocrl.key nocrl-db.txt nocrl-crlnum.txt
  gencrl_der nocrl.cnf inter-nocrl.crl

  # 8i. Good OCSP staple for leaf.crt (signed by inter.crt)
  printf "V\t301231235959Z\t\t%s\tunknown\t/CN=localhost\n" "$LEAF_SERIAL" > ocsp-good.txt
  "$O" ocsp -issuer inter.crt -cert leaf.crt -no_nonce -reqout leaf-ocsp.req
  "$O" ocsp -reqin leaf-ocsp.req -index ocsp-good.txt -CA inter.crt \
    -rsigner inter.crt -rkey inter.key -rmd sha384 -ndays "$OCSP_DAYS" \
    -respout leaf-ocsp-good.der
)

echo "PKI generated in $OUT_DIR (OpenSSL: $("$O" version), OCSP_DAYS=$OCSP_DAYS, CRL_PORT=$CRL_PORT)"
