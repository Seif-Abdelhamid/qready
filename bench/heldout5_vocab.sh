#!/bin/sh
# Broad crypto vocabulary, written independently of qready's rules (held-out-5 audit grep)
grep -rnIiE '\b(rsa|ecdsa|ecdh|ed25519|ed448|x25519|x448|dsa|diffie|md5|md4|sha-?1|sha1|tripledes|desede|3des|rc4|arcfour|blowfish|ml-?kem|ml-?dsa|slh-?dsa|kyber|dilithium|elliptic|secp[0-9]+[rk]1|p-?256|p-?384|p-?521|prime256v1|generate_?key|generatekey|keypair|key_size|keysize|modulus|createsign|createverify|createhash|createhmac|messagedigest|keyfactory|keypairgenerator|signature\.getinstance|cipher\.getinstance|hmac|hs256|hs384|hs512|rs256|rs384|rs512|es256|es384|es512|ps256|ps384|ps512|eddsa)\b' \
  --include='*.py' --include='*.go' --include='*.java' --include='*.js' --include='*.ts' --include='*.mjs' --include='*.cjs' "$1" \
  | grep -viE '/(test|tests|testdata|__tests__|spec|docs?|examples?)/|_test\.go:|Test\.java:|\.test\.|\.spec\.'
