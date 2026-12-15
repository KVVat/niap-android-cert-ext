#!/bin/bash
# Generates long-validity (10-year) NIAP-profile-compliant 3-tier PKI (EC P-384 / SHA-384)
# and X.509 CRL + OCSP fixtures for JVM unit tests in cert-lib.
set -euo pipefail

O="${OPENSSL_BIN:-/opt/homebrew/bin/openssl}"
OUT_DIR="$(cd "$(dirname "$0")" && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cd "$TMP_DIR"

make_ca_conf() {
  local conf="$1"
  local cert="$2"
  local key="$3"
  local db="$4"
  local crlnum="$5"
  local crlexts="$6"
  cat > "$conf" <<EOF
[ca]
default_ca = CA_default

[CA_default]
database = $db
crlnumber = $crlnum
certificate = $cert
private_key = $key
default_md = sha384
default_crl_days = 3650
crl_extensions = $crlexts

[crl_ext_std]
authorityKeyIdentifier = keyid:always

[crl_ext_delta]
authorityKeyIdentifier = keyid:always
2.5.29.27 = critical,ASN1:INTEGER:1
EOF
}

# --- 1. Root CA (EC P-384, SHA-384, keyCertSign + cRLSign) ---
"$O" ecparam -name secp384r1 -genkey -noout -out root.key
"$O" req -x509 -new -key root.key -sha384 -days 3650 -subj "/CN=NIAP CRL Test Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out root.crt

# --- 2. Intermediate CA (EC P-384, SHA-384, keyCertSign + cRLSign, HTTP + LDAP CDP) ---
"$O" ecparam -name secp384r1 -genkey -noout -out inter.key
"$O" req -new -key inter.key -subj "/CN=NIAP CRL Test Intermediate CA" -out inter.csr
cat > inter.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
crlDistributionPoints=URI:ldap://ldap.example.test/cn=root,URI:http://crl.example.test/root.crl
EOF
"$O" x509 -req -in inter.csr -CA root.crt -CAkey root.key -CAcreateserial -sha384 -days 3650 \
  -extfile inter.ext -out inter.crt

# --- 3. Intermediate CA WITHOUT cRLSign (for MDFPP Test 63) ---
"$O" ecparam -name secp384r1 -genkey -noout -out inter-nocrl.key
"$O" req -new -key inter-nocrl.key -subj "/CN=NIAP CRL Test No-cRLSign CA" -out inter-nocrl.csr
cat > inter-nocrl.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
crlDistributionPoints=URI:http://crl.example.test/root.crl
EOF
"$O" x509 -req -in inter-nocrl.csr -CA root.crt -CAkey root.key -CAcreateserial -sha384 -days 3650 \
  -extfile inter-nocrl.ext -out inter-nocrl.crt

# --- 4. Server Leaf (issued by inter.crt, HTTP CDP) ---
"$O" ecparam -name secp384r1 -genkey -noout -out leaf.key
"$O" req -new -key leaf.key -subj "/CN=localhost" -out leaf.csr
cat > leaf.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:localhost,IP:127.0.0.1
crlDistributionPoints=URI:http://crl.example.test/inter.crl
EOF
"$O" x509 -req -in leaf.csr -CA inter.crt -CAkey inter.key -CAcreateserial -sha384 -days 3650 \
  -extfile leaf.ext -out leaf.crt

# --- 5. Leaf with no CDP ---
"$O" ecparam -name secp384r1 -genkey -noout -out leaf-nocdp.key
"$O" req -new -key leaf-nocdp.key -subj "/CN=localhost" -out leaf-nocdp.csr
cat > leaf-nocdp.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:localhost
EOF
"$O" x509 -req -in leaf-nocdp.csr -CA inter.crt -CAkey inter.key -CAcreateserial -sha384 -days 3650 \
  -extfile leaf-nocdp.ext -out leaf-nocdp.crt

# --- 6. Leaf with LDAP-only CDP ---
"$O" ecparam -name secp384r1 -genkey -noout -out leaf-ldaponly.key
"$O" req -new -key leaf-ldaponly.key -subj "/CN=localhost" -out leaf-ldaponly.csr
cat > leaf-ldaponly.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:localhost
crlDistributionPoints=URI:ldap://ldap.example.test/cn=inter
EOF
"$O" x509 -req -in leaf-ldaponly.csr -CA inter.crt -CAkey inter.key -CAcreateserial -sha384 -days 3650 \
  -extfile leaf-ldaponly.ext -out leaf-ldaponly.crt

# --- 7. Leaf issued by inter-nocrl.crt ---
"$O" ecparam -name secp384r1 -genkey -noout -out leaf-nocrl.key
"$O" req -new -key leaf-nocrl.key -subj "/CN=localhost" -out leaf-nocrl.csr
cat > leaf-nocrl.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:localhost
crlDistributionPoints=URI:http://crl.example.test/inter-nocrl.crl
EOF
"$O" x509 -req -in leaf-nocrl.csr -CA inter-nocrl.crt -CAkey inter-nocrl.key -CAcreateserial -sha384 -days 3650 \
  -extfile leaf-nocrl.ext -out leaf-nocrl.crt

# --- 8. Root CRLs ---
INTER_SERIAL="$("$O" x509 -in inter.crt -noout -serial | cut -d= -f2)"
REV_DATE="$(date -u +%y%m%d%H%M%SZ)"

: > root-db-good.txt
printf "R\t391231235959Z\t%s,cACompromise\t%s\tunknown\t/CN=NIAP CRL Test Intermediate CA\n" \
  "$REV_DATE" "$INTER_SERIAL" > root-db-revoked.txt
echo "01" > root-crlnum-1.txt
echo "02" > root-crlnum-2.txt

gencrl_der() {
  local conf="$1"
  local out="$2"
  shift 2
  "$O" ca -config "$conf" -gencrl "$@" -out "$out.pem"
  "$O" crl -in "$out.pem" -outform DER -out "$out"
}

make_ca_conf root-good.cnf root.crt root.key root-db-good.txt root-crlnum-1.txt crl_ext_std
gencrl_der root-good.cnf root-good.crl

make_ca_conf root-revoked.cnf root.crt root.key root-db-revoked.txt root-crlnum-2.txt crl_ext_std
gencrl_der root-revoked.cnf root-inter-revoked.crl

# --- 9. Intermediate CRLs ---
LEAF_SERIAL="$("$O" x509 -in leaf.crt -noout -serial | cut -d= -f2)"

: > inter-db-good.txt
printf "R\t391231235959Z\t%s,keyCompromise\t%s\tunknown\t/CN=localhost\n" \
  "$REV_DATE" "$LEAF_SERIAL" > inter-db-revoked.txt
echo "01" > inter-crlnum-1.txt
echo "02" > inter-crlnum-2.txt
echo "03" > inter-crlnum-3.txt
echo "04" > inter-crlnum-4.txt
echo "05" > inter-crlnum-5.txt
echo "06" > inter-crlnum-6.txt

make_ca_conf inter-n1.cnf inter.crt inter.key inter-db-good.txt inter-crlnum-1.txt crl_ext_std
gencrl_der inter-n1.cnf inter-good-n1.crl

make_ca_conf inter-n2.cnf inter.crt inter.key inter-db-good.txt inter-crlnum-2.txt crl_ext_std
gencrl_der inter-n2.cnf inter-good-n2.crl

make_ca_conf inter-rev.cnf inter.crt inter.key inter-db-revoked.txt inter-crlnum-3.txt crl_ext_std
gencrl_der inter-rev.cnf inter-leaf-revoked.crl

make_ca_conf inter-sha256.cnf inter.crt inter.key inter-db-good.txt inter-crlnum-4.txt crl_ext_std
gencrl_der inter-sha256.cnf inter-sha256.crl -md sha256

make_ca_conf inter-exp.cnf inter.crt inter.key inter-db-good.txt inter-crlnum-5.txt crl_ext_std
gencrl_der inter-exp.cnf inter-expired.crl -crlsec 1
sleep 2

make_ca_conf inter-delta.cnf inter.crt inter.key inter-db-good.txt inter-crlnum-6.txt crl_ext_delta
gencrl_der inter-delta.cnf inter-delta.crl

# Corrupt CRL (flip last signature byte)
python3 - <<'PYEOF'
b = bytearray(open('inter-good-n1.crl', 'rb').read())
b[-1] ^= 0x01
open('inter-corrupt.crl', 'wb').write(bytes(b))
PYEOF

# --- 10. CRL signed by inter-nocrl (without cRLSign) ---
: > nocrl-db.txt
echo "01" > nocrl-crlnum.txt
make_ca_conf nocrl.cnf inter-nocrl.crt inter-nocrl.key nocrl-db.txt nocrl-crlnum.txt crl_ext_std
gencrl_der nocrl.cnf inter-nocrl.crl

# --- 11. OCSP Staples for leaf.crt (signed by inter.crt) ---
printf "V\t391231235959Z\t\t%s\tunknown\t/CN=localhost\n" "$LEAF_SERIAL" > ocsp-good.txt
printf "R\t391231235959Z\t%s\t%s\tunknown\t/CN=localhost\n" "$REV_DATE" "$LEAF_SERIAL" > ocsp-revoked.txt
"$O" ocsp -issuer inter.crt -cert leaf.crt -no_nonce -reqout leaf-ocsp.req
"$O" ocsp -reqin leaf-ocsp.req -index ocsp-good.txt -CA inter.crt \
  -rsigner inter.crt -rkey inter.key -rmd sha384 -ndays 3650 -respout leaf-ocsp-good.der
"$O" ocsp -reqin leaf-ocsp.req -index ocsp-revoked.txt -CA inter.crt \
  -rsigner inter.crt -rkey inter.key -rmd sha384 -ndays 3650 -respout leaf-ocsp-revoked.der

cp root.crt inter.crt inter-nocrl.crt leaf.crt leaf-nocdp.crt leaf-ldaponly.crt leaf-nocrl.crt \
   root-good.crl root-inter-revoked.crl \
   inter-good-n1.crl inter-good-n2.crl inter-leaf-revoked.crl inter-sha256.crl \
   inter-expired.crl inter-delta.crl inter-corrupt.crl inter-nocrl.crl \
   leaf-ocsp-good.der leaf-ocsp-revoked.der \
   "$OUT_DIR/"
echo "Generated CRL test fixtures in $OUT_DIR"
