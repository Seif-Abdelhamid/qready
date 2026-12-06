#!/usr/bin/env bash
# End-to-end lab: build the PKI and the SoftHSM2 token, start five local TLS servers, run one qready
# scan over all of them plus the source fixtures and the PKI directory, then stop the servers.
# Writes reports/lab-cbom.json and reports/lab-report.md. Localhost only.
set -euo pipefail
cd "$(dirname "$0")/.."
OPENSSL="${OPENSSL:-openssl}"
export OPENSSL
lab/pki.sh
lab/hsm.sh
python lab/servers.py start
trap 'python lab/servers.py stop' EXIT
MODULE="${PKCS11_MODULE:-$(for m in /opt/homebrew/lib/softhsm/libsofthsm2.so /usr/lib/softhsm/libsofthsm2.so /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so; do [ -f "$m" ] && echo "$m" && break; done)}"
set +e
SOFTHSM2_CONF=lab/out/hsm/softhsm2.conf QREADY_PKCS11_PIN=1234 qready scan --openssl "$OPENSSL" \
  --tls 127.0.0.1:44301 --tls 127.0.0.1:44302 --tls 127.0.0.1:44303 --tls 127.0.0.1:44304 --tls 127.0.0.1:44305 \
  --code tests/fixtures/code --certs lab/out/pki \
  --pkcs11-module "$MODULE" --token qready-lab \
  --deps tests/fixtures/deps \
  --cbom reports/lab-cbom.json --report reports/lab-report.md --json reports/lab-findings.json --graph reports/lab-graph.json --fail-on P0
rc=$?
set -e
echo "qready exit code: $rc (1 = P0 findings present, expected for the lab)"
[ "$rc" -eq 1 ]
