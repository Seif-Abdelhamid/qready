#!/usr/bin/env bash
# SoftHSM2 token for the lab (all state under lab/out/hsm, never your system token store):
#   1. initialise a token "qready-lab"
#   2. generate a non-extractable ECDSA P-256 signing key (v1) and an RSA-3072 key inside the token
#   3. sign a message with v1 through PKCS#11 and verify the signature with OpenSSL using only the
#      exported *public* key (the private key never leaves the token)
#   4. rotate: generate v2 and re-sign; v1 stays for verifying old signatures
# Needs softhsm2 + OpenSC pkcs11-tool. The PINs are lab-only throwaway values.
set -euo pipefail
OPENSSL="${OPENSSL:-openssl}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/out/hsm"
MODULE="${PKCS11_MODULE:-$(for m in /opt/homebrew/lib/softhsm/libsofthsm2.so /usr/lib/softhsm/libsofthsm2.so /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so; do [ -f "$m" ] && echo "$m" && break; done)}"
[ -n "$MODULE" ] || { echo "libsofthsm2.so not found (set PKCS11_MODULE)" >&2; exit 2; }
rm -rf "$OUT" && mkdir -p "$OUT/tokens"
cat > "$OUT/softhsm2.conf" <<CONF
directories.tokendir = $OUT/tokens
objectstore.backend = file
log.level = ERROR
CONF
export SOFTHSM2_CONF="$OUT/softhsm2.conf"
PIN=1234; SO_PIN=5678
softhsm2-util --init-token --free --label qready-lab --pin "$PIN" --so-pin "$SO_PIN" >/dev/null
P11=(pkcs11-tool --module "$MODULE" --token-label qready-lab --login --pin "$PIN")

"${P11[@]}" --keypairgen --key-type EC:prime256v1 --label lab-signing-v1 --id 01 --usage-sign >/dev/null
"${P11[@]}" --keypairgen --key-type rsa:3072 --label lab-rsa-3072 --id 03 --usage-sign >/dev/null

echo "payment-batch-2026-12-06" > "$OUT/msg.txt"
sign_verify() { # <id> <label>
  # hash outside, sign the digest with plain CKM_ECDSA inside the token: SoftHSM2 2.6 (Debian) has no
  # CKM_ECDSA_SHA256, and ECDSA over a SHA-256 digest is the same signature as ECDSA-SHA256 over the message
  "$OPENSSL" dgst -sha256 -binary "$OUT/msg.txt" > "$OUT/msg.sha256"
  "${P11[@]}" --sign --id "$1" --mechanism ECDSA --signature-format openssl \
    --input-file "$OUT/msg.sha256" --output-file "$OUT/$2.sig" >/dev/null
  "${P11[@]}" --read-object --type pubkey --id "$1" --output-file "$OUT/$2.pub.der" >/dev/null
  "$OPENSSL" pkey -pubin -inform DER -in "$OUT/$2.pub.der" -out "$OUT/$2.pub.pem"
  "$OPENSSL" dgst -sha256 -verify "$OUT/$2.pub.pem" -signature "$OUT/$2.sig" "$OUT/msg.txt"
}
sign_verify 01 lab-signing-v1
# rotation: new key v2, new signatures use v2; v1 kept (verify-only) for old signatures
"${P11[@]}" --keypairgen --key-type EC:prime256v1 --label lab-signing-v2 --id 02 --usage-sign >/dev/null
sign_verify 02 lab-signing-v2
# the private keys must not be readable out of the token
# (pkcs11-tool exits 0 even when the token refuses, so check for an exported file, not the exit code)
"${P11[@]}" --read-object --type privkey --id 01 --output-file "$OUT/leak.der" >/dev/null 2>&1 || true
if [ -s "$OUT/leak.der" ]; then
  echo "FAIL: private key was extractable" >&2; exit 1
fi
echo "private key export refused by the token, as expected"
"${P11[@]}" --list-objects > "$OUT/objects.txt"
echo "object listing: $OUT/objects.txt (module $MODULE)"
