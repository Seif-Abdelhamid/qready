#!/usr/bin/env bash
# Build two private certificate hierarchies for the lab, all under lab/out (gitignored):
#   classical:  RSA-3072 root -> RSA-2048 intermediate -> ECDSA P-256 leaves
#   post-quantum: ML-DSA-87 root -> ML-DSA-65 intermediate -> ML-DSA-65 leaf
# plus a legacy RSA-1024/SHA-1 certificate, a leaf that expires in 5 days, and a revoked leaf with a CRL.
# Needs OpenSSL >= 3.5 (ML-DSA). Nothing here leaves localhost.
set -euo pipefail
OPENSSL="${OPENSSL:-openssl}"
OUT="$(cd "$(dirname "$0")" && pwd)/out"
rm -rf "$OUT/pki" && mkdir -p "$OUT/pki" && cd "$OUT/pki"

ext_ca='basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid'
ext_leaf() { printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s,IP:127.0.0.1\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' "$1"; }

# root <name> <keyalg-args...>
root() {
  local n=$1
  shift
  "$OPENSSL" req -x509 -new -nodes "$@" -keyout "$n.key" -out "$n.pem" -days 3650 \
    -subj "/O=qready lab/CN=$n" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2> /dev/null
}
# issue <name> <issuer> <days> <extfile> <keyalg-args...>
issue() {
  local n=$1 iss=$2 days=$3 ext=$4
  shift 4
  "$OPENSSL" req -new -nodes "$@" -keyout "$n.key" -out "$n.csr" -subj "/O=qready lab/CN=$n" 2> /dev/null
  "$OPENSSL" x509 -req -in "$n.csr" -CA "$iss.pem" -CAkey "$iss.key" -CAcreateserial \
    -days "$days" -extfile "$ext" -out "$n.pem" 2> /dev/null
}

printf "$ext_ca" > ca.ext
# classical hierarchy
root classical-root -newkey rsa:3072
issue classical-int classical-root 1825 ca.ext -newkey rsa:2048
for leaf in classic.lab hybridkex.lab; do
  ext_leaf "$leaf" > "$leaf.ext"
  issue "$leaf" classical-int 90 "$leaf.ext" -newkey ec -pkeyopt ec_paramgen_curve:P-256
done
ext_leaf expiring.lab > expiring.ext
issue expiring.lab classical-int 5 expiring.ext -newkey ec -pkeyopt ec_paramgen_curve:P-256
ext_leaf legacy.lab > legacy.ext
issue tls12.lab classical-int 90 legacy.ext -newkey rsa:2048
# post-quantum hierarchy
root pqc-root -newkey mldsa87
issue pqc-int pqc-root 1825 ca.ext -newkey mldsa65
ext_leaf pqc.lab > pqc.ext
issue pqc.lab pqc-int 90 pqc.ext -newkey mldsa65
# legacy self-signed RSA-1024 / SHA-1 (file inventory only; never served)
"$OPENSSL" req -x509 -new -nodes -newkey rsa:1024 -sha1 -keyout legacy-1024.key -out legacy-1024.pem \
  -days 365 -subj "/O=qready lab/CN=legacy-1024" 2> /dev/null

# chains (leaf + intermediate) for the servers
for leaf in classic.lab hybridkex.lab expiring.lab tls12.lab; do cat "$leaf.pem" classical-int.pem > "$leaf.chain.pem"; done
cat pqc.lab.pem pqc-int.pem > pqc.lab.chain.pem

# revocation: a CA database for the classical intermediate, revoke one leaf, publish a CRL
mkdir -p ca && : > ca/index.txt && echo 1000 > ca/crlnumber
cat > ca.cnf << EOF
[ca]
default_ca = lab
[lab]
database = ca/index.txt
crlnumber = ca/crlnumber
certificate = classical-int.pem
private_key = classical-int.key
default_md = sha256
default_crl_days = 7
EOF
ext_leaf revoked.lab > revoked.ext
issue revoked.lab classical-int 90 revoked.ext -newkey ec -pkeyopt ec_paramgen_curve:P-256
"$OPENSSL" ca -config ca.cnf -valid revoked.lab.pem 2> /dev/null
"$OPENSSL" ca -config ca.cnf -revoke revoked.lab.pem -crl_reason keyCompromise 2> /dev/null
"$OPENSSL" ca -config ca.cnf -gencrl -out classical-int.crl.pem 2> /dev/null
cat classical-root.pem classical-int.pem > classical-bundle.pem

# checks: both chains verify, the revoked leaf fails CRL checking, the good leaf passes it
"$OPENSSL" verify -CAfile classical-root.pem -untrusted classical-int.pem classic.lab.pem
"$OPENSSL" verify -CAfile pqc-root.pem -untrusted pqc-int.pem pqc.lab.pem
"$OPENSSL" verify -crl_check -CAfile classical-bundle.pem -CRLfile classical-int.crl.pem classic.lab.pem
if "$OPENSSL" verify -crl_check -CAfile classical-bundle.pem -CRLfile classical-int.crl.pem revoked.lab.pem 2> /dev/null; then
  echo "FAIL: revoked certificate verified" >&2
  exit 1
fi
echo "revoked.lab.pem: rejected (revoked), as expected"
rm -f ./*.csr ./*.ext ./*.srl
